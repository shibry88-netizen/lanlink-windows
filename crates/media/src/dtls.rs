//! LanLink DTLS-profile 记录层（UDP 上的认证加密记录与抗重放）。
//! 使用 X25519 + HKDF-SHA256 派生双向密钥，AES-128-CTR + HMAC-SHA256 做 Encrypt-then-MAC。
//! 记录头兼容 DTLS 1.2 的 ContentType / Version / Epoch / SequenceNumber 布局。

use crate::crypto::{aes_ctr_xor, hkdf_sha256, hmac_sha256};
use lanlink_core::CoreError;
use std::fmt;

pub const RECORD_ALERT: u8 = 21;
pub const RECORD_HANDSHAKE: u8 = 22;
pub const RECORD_APPLICATION: u8 = 23;
pub const DTLS_VERSION_MAJOR: u8 = 0xFE;
pub const DTLS_VERSION_MINOR: u8 = 0xFD; // DTLS 1.2
pub const HEADER_LEN: usize = 13;
pub const MAC_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaError {
    Crypto(String),
    Malformed(String),
    Replay(String),
    Core(CoreError),
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MediaError::Crypto(m) => write!(f, "加密错误: {}", m),
            MediaError::Malformed(m) => write!(f, "报文格式错误: {}", m),
            MediaError::Replay(m) => write!(f, "重放/序号错误: {}", m),
            MediaError::Core(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for MediaError {}
impl From<CoreError> for MediaError {
    fn from(e: CoreError) -> Self { MediaError::Core(e) }
}

#[derive(Debug, Clone)]
pub struct DtlsKeys {
    pub tx_enc: [u8; 16],
    pub rx_enc: [u8; 16],
    pub tx_mac: [u8; 32],
    pub rx_mac: [u8; 32],
    pub tx_iv: [u8; 16],
    pub rx_iv: [u8; 16],
}

/// 由 X25519 共享密钥与会话 salt 派生 144 字节材料，客户端/服务端对调收发方向。
/// 布局固定，与 Android `DtlsSrtpChannel.deriveKeys` 完全一致。
pub fn derive_dtls_keys(shared: &[u8; 32], salt: &[u8; 32], is_client: bool) -> DtlsKeys {
    let okm = hkdf_sha256(shared, salt, b"lanlink-dtls-v1", 144);
    let take16 = |off: usize| -> [u8; 16] {
        let mut a = [0u8; 16];
        a.copy_from_slice(&okm[off..off + 16]);
        a
    };
    let take32 = |off: usize| -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(&okm[off..off + 32]);
        a
    };
    let (a_enc, b_enc) = (take16(0), take16(16));
    let (a_mac, b_mac) = (take32(32), take32(64));
    let (a_iv, b_iv) = (take16(96), take16(112));
    if is_client {
        DtlsKeys { tx_enc: a_enc, rx_enc: b_enc, tx_mac: a_mac, rx_mac: b_mac, tx_iv: a_iv, rx_iv: b_iv }
    } else {
        DtlsKeys { tx_enc: b_enc, rx_enc: a_enc, tx_mac: b_mac, rx_mac: a_mac, tx_iv: b_iv, rx_iv: a_iv }
    }
}

#[derive(Debug, Clone)]
pub struct DtlsRecord {
    pub kind: u8,
    pub epoch: u16,
    pub seq: u64,
    pub plaintext: Vec<u8>,
}

fn counter_block(iv: &[u8; 16], epoch: u16, seq: u64) -> [u8; 16] {
    let mut c = [0u8; 16];
    c[0..4].copy_from_slice(&iv[0..4]);
    c[4..6].copy_from_slice(&epoch.to_be_bytes());
    c[6..12].copy_from_slice(&seq.to_be_bytes()[2..8]); // 48-bit 序号
    c[12..16].copy_from_slice(&[0, 0, 0, 2]); // 初始块计数 2（避开 0/1）
    c
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 48 位滑动重放窗口（窗口大小 64）。
#[derive(Debug, Default)]
pub struct ReplayWindow {
    max_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn check_and_update(&mut self, seq: u64) -> bool {
        if seq > self.max_seq {
            let shift = (seq - self.max_seq).min(64);
            self.bitmap = (self.bitmap << shift) | 1;
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 { return false; }
        if (self.bitmap >> diff) & 1 != 0 { return false; }
        self.bitmap |= 1u64 << diff;
        true
    }
}

pub fn seal(kind: u8, epoch: u16, seq: u64, plaintext: &[u8],
            enc_key: &[u8; 16], mac_key: &[u8; 32], iv: &[u8; 16]) -> Result<Vec<u8>, MediaError> {
    if seq >= (1u64 << 48) { return Err(MediaError::Malformed("序号超过 48 位".into())); }
    let body_len = plaintext.len() + MAC_LEN;
    if body_len > u16::MAX as usize { return Err(MediaError::Malformed("记录体过大".into())); }
    let mut header = [0u8; HEADER_LEN];
    header[0] = kind;
    header[1] = DTLS_VERSION_MAJOR;
    header[2] = DTLS_VERSION_MINOR;
    header[3..5].copy_from_slice(&epoch.to_be_bytes());
    header[5..11].copy_from_slice(&seq.to_be_bytes()[2..8]);
    header[11..13].copy_from_slice(&(body_len as u16).to_be_bytes());

    let mut ciphertext = plaintext.to_vec();
    let counter = counter_block(iv, epoch, seq);
    aes_ctr_xor(&mut ciphertext, &counter, enc_key);

    let mut mac_input = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    mac_input.extend_from_slice(&header);
    mac_input.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(mac_key, &mac_input);

    let mut out = Vec::with_capacity(HEADER_LEN + body_len);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag[..MAC_LEN]);
    Ok(out)
}

pub fn open(packet: &[u8], expected_epoch: u16, enc_key: &[u8; 16],
            mac_key: &[u8; 32], iv: &[u8; 16], replay: &mut ReplayWindow)
            -> Result<DtlsRecord, MediaError> {
    if packet.len() < HEADER_LEN + MAC_LEN {
        return Err(MediaError::Malformed("DTLS 记录截断".into()));
    }
    if packet[1] != DTLS_VERSION_MAJOR || packet[2] != DTLS_VERSION_MINOR {
        return Err(MediaError::Malformed("DTLS 版本不匹配".into()));
    }
    let epoch = u16::from_be_bytes([packet[3], packet[4]]);
    if epoch != expected_epoch {
        return Err(MediaError::Malformed(format!("epoch 不匹配: {} != {}", epoch, expected_epoch)));
    }
    let seq = {
        let mut b = [0u8; 8];
        b[2..8].copy_from_slice(&packet[5..11]);
        u64::from_be_bytes(b)
    };
    let body_len = u16::from_be_bytes([packet[11], packet[12]]) as usize;
    if body_len < MAC_LEN || HEADER_LEN + body_len != packet.len() {
        return Err(MediaError::Malformed("记录长度字段不一致".into()));
    }
    let ct = &packet[HEADER_LEN..packet.len() - MAC_LEN];
    let tag = &packet[packet.len() - MAC_LEN..];
    let mut mac_input = Vec::with_capacity(HEADER_LEN + ct.len());
    mac_input.extend_from_slice(&packet[..HEADER_LEN]);
    mac_input.extend_from_slice(ct);
    let expected = hmac_sha256(mac_key, &mac_input);
    if !constant_time_eq(tag, &expected[..MAC_LEN]) {
        return Err(MediaError::Crypto("DTLS 记录认证失败".into()));
    }
    if !replay.check_and_update(seq) {
        return Err(MediaError::Replay(format!("丢弃重放记录 seq={}", seq)));
    }
    let mut plaintext = ct.to_vec();
    let counter = counter_block(iv, epoch, seq);
    aes_ctr_xor(&mut plaintext, &counter, enc_key);
    Ok(DtlsRecord { kind: packet[0], epoch, seq, plaintext })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519;

    /// 返回 (客户端密钥, 服务端密钥)：客户端发送方向 == 服务端接收方向。
    fn key_pair() -> (DtlsKeys, DtlsKeys) {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let base = [9u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let shared = x25519(&a, &x25519(&b, &base));
        let salt = [3u8; 32];
        (derive_dtls_keys(&shared, &salt, true), derive_dtls_keys(&shared, &salt, false))
    }

    #[test]
    fn seal_open_and_replay() {
        let (client, server) = key_pair();
        let pkt = seal(RECORD_APPLICATION, 0, 7, b"hello media",
                       &client.tx_enc, &client.tx_mac, &client.tx_iv).unwrap();
        let mut w = ReplayWindow::default();
        let rec = open(&pkt, 0, &server.rx_enc, &server.rx_mac, &server.rx_iv, &mut w).unwrap();
        assert_eq!(rec.plaintext, b"hello media");
        assert!(matches!(
            open(&pkt, 0, &server.rx_enc, &server.rx_mac, &server.rx_iv, &mut w),
            Err(MediaError::Replay(_))
        ));
        // 篡改密文必须认证失败
        let mut bad = pkt.clone();
        bad[HEADER_LEN] ^= 1;
        assert!(matches!(
            open(&bad, 0, &server.rx_enc, &server.rx_mac, &server.rx_iv, &mut w),
            Err(MediaError::Crypto(_))
        ));
    }
}
