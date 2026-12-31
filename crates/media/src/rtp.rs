//! RTP (RFC 3550) 与 H.264 RTP 载荷格式 (RFC 6184)：
//! 单 NALU、FU-A 分片与 Annex-B 分割，供 Android MediaCodec 直接消费。

use crate::dtls::MediaError;

pub const RTP_PT_H264: u8 = 96;
pub const DEFAULT_MTU: usize = 1200;
pub const NALU_TYPE_FU_A: u8 = 28;
pub const NALU_TYPE_STAP_A: u8 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub version: u8,
    pub padding: bool,
    pub extension: bool,
    pub csrc_count: u8,
    pub marker: bool,
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub header_len: usize,
}

impl RtpHeader {
    pub fn parse(data: &[u8]) -> Result<(Self, usize), MediaError> {
        if data.len() < 12 {
            return Err(MediaError::Malformed("RTP 头不足 12 字节".into()));
        }
        let version = data[0] >> 6;
        if version != 2 {
            return Err(MediaError::Malformed(format!("不支持的 RTP 版本 {}", version)));
        }
        let padding = (data[0] >> 5) & 1 != 0;
        let extension = (data[0] >> 4) & 1 != 0;
        let csrc_count = data[0] & 0x0F;
        let marker = (data[1] >> 7) & 1 != 0;
        let payload_type = data[1] & 0x7F;
        let seq = u16::from_be_bytes([data[2], data[3]]);
        let timestamp = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let ssrc = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
        let mut len = 12 + (csrc_count as usize) * 4;
        if extension {
            if len + 4 > data.len() {
                return Err(MediaError::Malformed("RTP 扩展头截断".into()));
            }
            let words = u16::from_be_bytes([data[len + 2], data[len + 3]]) as usize;
            len += 4 + words * 4;
        }
        if len > data.len() {
            return Err(MediaError::Malformed("RTP 头越界".into()));
        }
        Ok((Self {
            version, padding, extension, csrc_count, marker, payload_type,
            seq, timestamp, ssrc, header_len: len,
        }, len))
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push((2 << 6) | ((self.padding as u8) << 5) | ((self.extension as u8) << 4) | (self.csrc_count & 0x0F));
        out.push(((self.marker as u8) << 7) | (self.payload_type & 0x7F));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
    }
}

pub fn build_rtp(seq: u16, timestamp: u32, ssrc: u32, marker: bool,
                 payload_type: u8, payload: &[u8]) -> Vec<u8> {
    let header = RtpHeader {
        version: 2, padding: false, extension: false, csrc_count: 0,
        marker, payload_type, seq, timestamp, ssrc, header_len: 12,
    };
    let mut out = Vec::with_capacity(12 + payload.len());
    header.write(&mut out);
    out.extend_from_slice(payload);
    out
}

/// 从 Annex-B 字节流中切出裸 NALU（不含起始码）。
pub fn split_annex_b(data: &[u8]) -> Vec<&[u8]> {
    let mut nalus = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 2 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            if i > start && data[start..i].iter().any(|b| *b != 0) {
                nalus.push(&data[start..i]);
            }
            start = i + 3;
            i += 3;
            continue;
        }
        i += 1;
    }
    if start < data.len() && data[start..].iter().any(|b| *b != 0) {
        nalus.push(&data[start..]);
    }
    nalus
}

/// 将单个裸 NALU 打包为 1 个或多个 RTP 包（单 NALU 或 FU-A）。marker 仅最后一包置位。
pub fn packetize_nalu(nalu: &[u8], seq: &mut u16, timestamp: u32, ssrc: u32,
                      mtu: usize) -> Result<Vec<Vec<u8>>, MediaError> {
    if nalu.len() < 2 { return Ok(Vec::new()); }
    let nal_header = nalu[0];
    let nal_type = nal_header & 0x1F;
    let max_payload = mtu.saturating_sub(12 + 13 + 16 + 10).max(64); // RTP头+DTLS头/MAC+SRTP标签
    let mut out = Vec::new();

    if nalu.len() <= max_payload {
        let pkt = build_rtp(*seq, timestamp, ssrc, true, RTP_PT_H264, nalu);
        *seq = seq.wrapping_add(1);
        out.push(pkt);
        return Ok(out);
    }

    // FU-A：指示字节 (type=28) + 头字节 (S/E/R + type)
    let fu_indicator = (nal_header & 0xE0) | NALU_TYPE_FU_A;
    let fragment_units = nalu[1..].chunks(max_payload - 2).collect::<Vec<_>>();
    let count = fragment_units.len();
    for (idx, frag) in fragment_units.iter().enumerate() {
        let start_bit = if idx == 0 { 0x80 } else { 0 };
        let end_bit = if idx + 1 == count { 0x40 } else { 0 };
        let fu_header = start_bit | end_bit | nal_type;
        let mut payload = Vec::with_capacity(2 + frag.len());
        payload.push(fu_indicator);
        payload.push(fu_header);
        payload.extend_from_slice(frag);
        let pkt = build_rtp(*seq, timestamp, ssrc, idx + 1 == count, RTP_PT_H264, &payload);
        *seq = seq.wrapping_add(1);
        out.push(pkt);
    }
    Ok(out)
}

/// FU-A / STAP-A / 单 NALU 重组器，输出裸 NALU（MediaCodec 需要附起始码或配置 csd）。
#[derive(Debug, Default)]
pub struct NaluReassembler {
    fu_buffer: Vec<u8>,
    fu_active: bool,
    fu_expected_seq: u16,
}

impl NaluReassembler {
    pub fn push(&mut self, payload: &[u8], seq: u16) -> Result<Option<Vec<u8>>, MediaError> {
        if payload.len() < 2 {
            return Err(MediaError::Malformed("H.264 RTP 载荷过短".into()));
        }
        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.fu_active = false;
                Ok(Some(payload.to_vec()))
            }
            NALU_TYPE_STAP_A => {
                // STAP-A：多个 2 字节长度前缀的裸 NALU，取第一个交给解码器（简化单帧场景）
                let mut pos = 1usize;
                while pos + 2 <= payload.len() {
                    let n = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
                    pos += 2;
                    if pos + n > payload.len() { break; }
                    if n > 0 { return Ok(Some(payload[pos..pos + n].to_vec())); }
                    pos += n;
                }
                Ok(None)
            }
            NALU_TYPE_FU_A => {
                let fu_header = payload[1];
                let start = (fu_header & 0x80) != 0;
                let end = (fu_header & 0x40) != 0;
                let type_id = fu_header & 0x1F;
                if start {
                    let nal_header = (payload[0] & 0xE0) | type_id;
                    self.fu_buffer.clear();
                    self.fu_buffer.push(nal_header);
                    self.fu_active = true;
                } else if !self.fu_active || seq != self.fu_expected_seq {
                    self.fu_active = false;
                    return Err(MediaError::Replay("FU-A 分片失序".into()));
                }
                self.fu_buffer.extend_from_slice(&payload[2..]);
                self.fu_expected_seq = seq.wrapping_add(1);
                if end {
                    self.fu_active = false;
                    let out = std::mem::take(&mut self.fu_buffer);
                    return Ok(Some(out));
                }
                Ok(None)
            }
            _ => Ok(None), // SPS/PPS/SEI 等非帧 NALU 由上层按需提取
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_b_split_and_rtp_roundtrip() {
        let stream = [0,0,0,1, 0x67,0x42, 0,0,1, 0x65,0x88,0x99];
        let nalus = split_annex_b(&stream);
        assert_eq!(nalus.len(), 2);
        assert_eq!(nalus[0], &[0x67, 0x42]);
        assert_eq!(nalus[1], &[0x65, 0x88, 0x99]);
        let pkt = build_rtp(1, 90000, 0x1234, true, RTP_PT_H264, nalus[1]);
        let (hdr, off) = RtpHeader::parse(&pkt).unwrap();
        assert_eq!(hdr.seq, 1);
        assert_eq!(hdr.marker, true);
        assert_eq!(&pkt[off..], nalus[1]);
    }

    #[test]
    fn fu_a_fragment_reassemble() {
        let nalu: Vec<u8> = std::iter::once(0x65u8).chain(std::iter::repeat(0xAB).take(3000)).collect();
        let mut seq = 10u16;
        let packets = packetize_nalu(&nalu, &mut seq, 1234, 7, 1200).unwrap();
        assert!(packets.len() > 1);
        let mut reasm = NaluReassembler::default();
        let mut result = None;
        for pkt in packets {
            let (hdr, off) = RtpHeader::parse(&pkt).unwrap();
            if let Some(n) = reasm.push(&pkt[off..], hdr.seq).unwrap() {
                result = Some(n);
            }
        }
        assert_eq!(result.unwrap(), nalu);
    }
}
