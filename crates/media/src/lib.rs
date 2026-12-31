//! LanLink 媒体通道：DTLS-profile 记录层 + RFC 3711 SRTP + RTP/H.264/Opus + RTX/NACK。
//! 双端共享同一套字节级协议，Android 侧见 `media/DtlsSrtpChannel.kt` 与 `media/H264Decoder.kt`。

pub mod crypto;
pub mod dtls;
pub mod health;
pub mod rtp;
pub mod rtx;
pub mod srtp;
pub mod switch;

use dtls::{DtlsKeys, MediaError, ReplayWindow, RECORD_APPLICATION};
use rtp::{build_rtp, split_annex_b, NaluReassembler, RtpHeader};
use srtp::SrtpKeys;
use rtx::{MediaFeedback, NackTracker, RtxCache, NACK_INTERVAL_MS, NACK_WAIT_MS, RTX_MAX_CACHE};
use std::collections::{HashSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const RTP_PT_OPUS: u8 = 111;
pub const VIDEO_SSRC: u32 = 0x4C41_4E4C;
pub const AUDIO_SSRC: u32 = 0x4C41_5544;
pub const DUMMY_SALT: [u8; 32] = [0x4C, 0x61, 0x6E, 0x4C, 0x69, 0x6E, 0x6B, 0x31,
                                  0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
                                  0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                                  0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50];

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_millis() as u64
}

#[derive(Debug, Clone)]
pub struct MediaSession {
    pub dtls: DtlsKeys,
    pub srtp: SrtpKeys,
    pub is_client: bool,
}

impl MediaSession {
    /// shared 为 X25519 ECDH 结果，salt 为握手阶段双方交换的 32 字节随机盐。
    pub fn new(shared: &[u8; 32], salt: &[u8; 32], is_client: bool) -> Self {
        Self {
            dtls: dtls::derive_dtls_keys(shared, salt, is_client),
            srtp: srtp::derive_srtp_keys(shared, salt, is_client),
            is_client,
        }
    }
}

/// 加密媒体通道：同时承载 H.264 视频与 Opus 音频 RTP，内置 RTX/NACK 与切换去重。
pub struct MediaChannel {
    sock: UdpSocket,
    peer: Option<SocketAddr>,
    dtls: DtlsKeys,
    epoch: u16,
    tx_seq: u64,
    rx_replay: ReplayWindow,
    video_srtp: srtp::SrtpContext,
    audio_srtp: srtp::SrtpContext,
    rtp_seq: u16,
    audio_rtp_seq: u16,
    mtu: usize,
    reassembler: NaluReassembler,
    last_sps: Option<Vec<u8>>,
    last_pps: Option<Vec<u8>>,
    video_rtx: RtxCache,
    audio_rtx: RtxCache,
    video_nack: NackTracker,
    audio_nack: NackTracker,
    pending_audio: VecDeque<Vec<u8>>,
    out_nack: Vec<u16>,
    seen_frames: HashSet<(u32, u32, u32)>,
    seen_order: VecDeque<(u32, u32, u32)>,
    seen_ts: u32,
    seen_idx: u32,
    channel_id: u32,
    force_keyframe: bool,
    buf: Vec<u8>,
}

impl MediaChannel {
    pub fn bind(addr: &str, session: MediaSession, mtu: usize, channel_id: u32) -> Result<Self, MediaError> {
        let sock = UdpSocket::bind(addr)
            .map_err(|e| MediaError::Crypto(format!("绑定 UDP {} 失败: {}", addr, e)))?;
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|e| MediaError::Crypto(e.to_string()))?;
        Ok(Self {
            sock, peer: None, dtls: session.dtls, epoch: 0, tx_seq: 0,
            rx_replay: ReplayWindow::default(),
            video_srtp: srtp::SrtpContext::new(session.srtp.clone()),
            audio_srtp: srtp::SrtpContext::new(session.srtp),
            rtp_seq: 1, audio_rtp_seq: 1, mtu: mtu.max(200),
            reassembler: NaluReassembler::default(), last_sps: None, last_pps: None,
            video_rtx: RtxCache::new(RTX_MAX_CACHE),
            audio_rtx: RtxCache::new(64),
            video_nack: NackTracker::new(1, NACK_WAIT_MS, NACK_INTERVAL_MS),
            audio_nack: NackTracker::new(1, NACK_WAIT_MS, NACK_INTERVAL_MS),
            pending_audio: VecDeque::new(), out_nack: Vec::new(),
            seen_frames: HashSet::new(), seen_order: VecDeque::new(),
            seen_ts: u32::MAX, seen_idx: 0,
            channel_id, force_keyframe: true, buf: vec![0u8; 65535],
        })
    }

    pub fn connect(&mut self, peer: SocketAddr) { self.peer = Some(peer); }
    pub fn local_addr(&self) -> Result<SocketAddr, MediaError> {
        self.sock.local_addr().map_err(|e| MediaError::Crypto(e.to_string()))
    }
    pub fn channel_id(&self) -> u32 { self.channel_id }
    pub fn set_channel_id(&mut self, id: u32) { self.channel_id = id; }
    pub fn request_keyframe(&mut self) { self.force_keyframe = true; }

    fn send_srtp_packet(&mut self, rtp: Vec<u8>, is_audio: bool) -> Result<(), MediaError> {
        let peer = self.peer.ok_or_else(|| MediaError::Malformed("未设置对端地址".into()))?;
        let (seq, timestamp) = {
            let (h, _) = RtpHeader::parse(&rtp)?;
            (h.seq, h.timestamp)
        };
        if is_audio {
            self.audio_rtx.store(seq, rtp.clone(), timestamp, now_ms());
        } else {
            self.video_rtx.store(seq, rtp.clone(), timestamp, now_ms());
        }
        let srtp_pkt = if is_audio {
            self.audio_srtp.protect(&rtp)?
        } else {
            self.video_srtp.protect(&rtp)?
        };
        let record = dtls::seal(
            RECORD_APPLICATION, self.epoch, self.tx_seq, &srtp_pkt,
            &self.dtls.tx_enc, &self.dtls.tx_mac, &self.dtls.tx_iv,
        )?;
        self.tx_seq += 1;
        self.sock.send_to(&record, peer)
            .map_err(|e| MediaError::Crypto(format!("UDP 发送失败: {}", e)))?;
        Ok(())
    }

    /// 发送一个 Annex-B 视频帧；自动提取 SPS/PPS 并在关键帧或通道切换后前置参数集。
    pub fn send_frame(&mut self, annex_b: &[u8], timestamp: u32) -> Result<usize, MediaError> {
        let nalus = split_annex_b(annex_b);
        if nalus.is_empty() { return Ok(0); }
        let mut sent = 0usize;
        for n in &nalus {
            match n.first().map(|b| b & 0x1F) {
                Some(7) => self.last_sps = Some(n.to_vec()),
                Some(8) => self.last_pps = Some(n.to_vec()),
                _ => {}
            }
        }
        let is_keyframe = self.force_keyframe || nalus.iter().any(|n| (n[0] & 0x1F) == 5);
        if is_keyframe {
            self.force_keyframe = false;
            if let Some(sps) = self.last_sps.clone() {
                for p in rtp::packetize_nalu(&sps, &mut self.rtp_seq, timestamp, VIDEO_SSRC, self.mtu)? {
                    self.send_srtp_packet(p, false)?; sent += 1;
                }
            }
            if let Some(pps) = self.last_pps.clone() {
                for p in rtp::packetize_nalu(&pps, &mut self.rtp_seq, timestamp, VIDEO_SSRC, self.mtu)? {
                    self.send_srtp_packet(p, false)?; sent += 1;
                }
            }
        }
        for n in nalus {
            if matches!(n.first().map(|b| b & 0x1F), Some(7 | 8)) { continue; }
            for p in rtp::packetize_nalu(n, &mut self.rtp_seq, timestamp, VIDEO_SSRC, self.mtu)? {
                self.send_srtp_packet(p, false)?; sent += 1;
            }
        }
        Ok(sent)
    }

    /// 发送一个 Opus 音频帧（RFC 7587，20ms 帧，PT=111）。
    pub fn send_audio_frame(&mut self, opus: &[u8], timestamp: u32) -> Result<(), MediaError> {
        let rtp = build_rtp(self.audio_rtp_seq, timestamp, AUDIO_SSRC, false, RTP_PT_OPUS, opus);
        self.audio_rtp_seq = self.audio_rtp_seq.wrapping_add(1);
        self.send_srtp_packet(rtp, true)
    }

    /// 处理接收端 MediaFeedback，从 RTX 缓存按 seq 重传原始 RTP 包，返回重传数量。
    pub fn handle_feedback(&mut self, fb: &MediaFeedback) -> Result<usize, MediaError> {
        let mut count = 0;
        let now = now_ms();
        for seq in &fb.nack_seqs {
            let cached = if fb.is_audio {
                self.audio_rtx.retrieve(*seq, now)
            } else {
                self.video_rtx.retrieve(*seq, now)
            };
            if let Some(rtp) = cached {
                let peer = self.peer.ok_or_else(|| MediaError::Malformed("未设置对端地址".into()))?;
                let srtp_pkt = if fb.is_audio {
                    self.audio_srtp.protect(&rtp)?
                } else {
                    self.video_srtp.protect(&rtp)?
                };
                let record = dtls::seal(RECORD_APPLICATION, self.epoch, self.tx_seq, &srtp_pkt,
                    &self.dtls.tx_enc, &self.dtls.tx_mac, &self.dtls.tx_iv)?;
                self.tx_seq += 1;
                self.sock.send_to(&record, peer)
                    .map_err(|e| MediaError::Crypto(format!("RTX 发送失败: {}", e)))?;
                count += 1;
            }
        }
        Ok(count)
    }

    /// 周期生成视频反馈（NACK + 残余丢包率），供上层经加密控制信道发送。
    pub fn poll_video_feedback(&mut self, rtt_ms: u32, jitter_ms: u32,
                               rendered_fps: u32, decode_ms: u32) -> MediaFeedback {
        let (nack, _expired) = self.video_nack.on_tick(now_ms());
        let mut merged = std::mem::take(&mut self.out_nack);
        for s in nack { if !merged.contains(&s) { merged.push(s); } }
        MediaFeedback {
            is_audio: false, nack_seqs: merged, rtt_ms, jitter_ms,
            loss_ratio: self.video_nack.loss_ratio(),
            freeze_count: 0, rendered_fps, bwe_bps: 0, decode_ms,
            channel_id: self.channel_id,
        }
    }

    pub fn poll_audio_feedback(&mut self) -> MediaFeedback {
        let (nack, _) = self.audio_nack.on_tick(now_ms());
        MediaFeedback {
            is_audio: true, nack_seqs: nack, loss_ratio: self.audio_nack.loss_ratio(),
            channel_id: self.channel_id, ..Default::default()
        }
    }

    fn mark_seen(&mut self, key: (u32, u32, u32)) -> bool {
        if self.seen_frames.contains(&key) { return false; }
        self.seen_frames.insert(key);
        self.seen_order.push_back(key);
        while self.seen_order.len() > 256 {
            if let Some(old) = self.seen_order.pop_front() { self.seen_frames.remove(&old); }
        }
        true
    }

    /// 接收一个完整视频帧（Annex-B）；超时返回 Ok(None)。音频帧自动缓存至 recv_audio_frame。
    pub fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, MediaError> {
        let now = now_ms();
        loop {
            let n = match self.sock.recv_from(&mut self.buf) {
                Ok((n, _)) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => return Ok(None),
                Err(e) => return Err(MediaError::Crypto(format!("UDP 接收失败: {}", e))),
            };
            let record = match dtls::open(
                &self.buf[..n], self.epoch, &self.dtls.rx_enc,
                &self.dtls.rx_mac, &self.dtls.rx_iv, &mut self.rx_replay,
            ) {
                Ok(r) => r,
                Err(MediaError::Replay(_)) => continue,
                Err(e) => return Err(e),
            };
            if record.kind != RECORD_APPLICATION { continue; }
            // SRTP ROC/重放窗口按 SSRC 独立维护：先看明文 RTP 头的 PT 选择视频或音频上下文
            let pt = record.plaintext.get(1).map(|b| b & 0x7F).unwrap_or(0);
            let rtp = if pt == RTP_PT_OPUS {
                self.audio_srtp.unprotect(&record.plaintext)?
            } else {
                self.video_srtp.unprotect(&record.plaintext)?
            };
            let (hdr, off) = RtpHeader::parse(&rtp)?;
            if hdr.payload_type == RTP_PT_OPUS {
                let _ = self.audio_nack.on_packet(hdr.seq, now);
                self.pending_audio.push_back(rtp[off..].to_vec());
                continue;
            }
            let nack = self.video_nack.on_packet(hdr.seq, now)?;
            if !nack.is_empty() {
                self.out_nack.extend(nack); // 由上层经加密控制信道发送给发送端
            }
            if let Some(nalu) = self.reassembler.push(&rtp[off..], hdr.seq)? {
                // 切换双发去重：同一帧的 SPS/PPS/IDR 共享 RTP 时间戳，按时间戳内的 NALU 序号区分
                let idx = if hdr.timestamp == self.seen_ts {
                    self.seen_idx = self.seen_idx.wrapping_add(1);
                    self.seen_idx
                } else {
                    self.seen_ts = hdr.timestamp;
                    self.seen_idx = 0;
                    0
                };
                if !self.mark_seen((hdr.timestamp, VIDEO_SSRC, idx)) { continue; }
                let mut frame = Vec::with_capacity(4 + nalu.len());
                frame.extend_from_slice(&[0, 0, 0, 1]);
                frame.extend_from_slice(&nalu);
                return Ok(Some(frame));
            }
        }
    }

    pub fn recv_audio_frame(&mut self) -> Option<Vec<u8>> {
        self.pending_audio.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519;
    use crate::rtp::DEFAULT_MTU;

    fn pair() -> (MediaChannel, MediaChannel) {
        let a_priv = [3u8; 32];
        let b_priv = [4u8; 32];
        let base = [9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
        let shared = x25519(&a_priv, &x25519(&b_priv, &base));
        let sess_a = MediaSession::new(&shared, &DUMMY_SALT, true);
        let sess_b = MediaSession::new(&shared, &DUMMY_SALT, false);
        let mut tx = MediaChannel::bind("127.0.0.1:0", sess_a, DEFAULT_MTU, 1).unwrap();
        let rx = MediaChannel::bind("127.0.0.1:0", sess_b, DEFAULT_MTU, 1).unwrap();
        tx.connect(rx.local_addr().unwrap());
        (tx, rx)
    }

    #[test]
    fn loopback_encrypted_video_audio_and_rtx() {
        let (mut tx, mut rx) = pair();
        let frame: Vec<u8> = [0,0,0,1, 0x67,0x42,0xC0,0x28, 0,0,0,1, 0x68,0xCE,0x3C,0x80,
                             0,0,0,1, 0x65,0x88,0x84,0x21,0x0A,0xFF]
            .iter().copied().collect();
        assert_eq!(tx.send_frame(&frame, 90_000).unwrap(), 3);
        tx.send_audio_frame(&[0xF8, 0xFF, 0xFE], 48_000).unwrap();
        let mut got = Vec::new();
        // 每个 NALU（SPS/PPS/IDR）各产出一帧 Annex-B，同一时间戳内按 NALU 序号去重
        for _ in 0..3 {
            if let Some(f) = rx.recv_frame().unwrap() { got.push(f); }
        }
        assert_eq!(got.len(), 3);
        assert_eq!(&got[0][4..9], &frame[4..9]);   // SPS（Annex-B 边界含一个尾部 0 字节）
        assert_eq!(got[1][4], 0x68);               // PPS
        assert_eq!(&got[2][4..], &frame[20..]);    // IDR NALU
        // 音频包排在视频包之后：再调一次 recv_frame 读空套接字（超时返回 None），音频进入缓存
        assert!(rx.recv_frame().unwrap().is_none());
        assert_eq!(rx.recv_audio_frame(), Some(vec![0xF8, 0xFF, 0xFE]));
    }
}
