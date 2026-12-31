//! SRTP (RFC 3711) AES-128-CTR + HMAC-SHA1 认证，携带 10 字节认证标签。
//! 密钥由 RFC 3711 §4.3.2 KDF 从会话主密钥/主盐派生，双端算法完全一致。

use crate::crypto::{aes_ctr_xor, hkdf_sha256, hmac_sha1, Aes128};
use crate::dtls::MediaError;
use crate::rtp::RtpHeader;

pub const SRTP_AUTH_TAG_LEN: usize = 10;
const LABEL_ENC: u8 = 0x00;
const LABEL_AUTH: u8 = 0x01;
const LABEL_SALT: u8 = 0x02;

#[derive(Debug, Clone)]
pub struct SrtpKeys {
    pub tx_enc: [u8; 16],
    pub tx_auth: [u8; 20],
    pub tx_salt: [u8; 14],
    pub rx_enc: [u8; 16],
    pub rx_auth: [u8; 20],
    pub rx_salt: [u8; 14],
}

/// RFC 3711 §4.3.2 KDF：AES(master_key, master_salt || (label ^ n_hi) || n_lo)
fn rfc3711_kdf(master_key: &[u8; 16], master_salt: &[u8; 14], label: u8, len: usize) -> Vec<u8> {
    let aes = Aes128::new(master_key);
    let mut out = Vec::with_capacity(len);
    let mut n = 0u16;
    while out.len() < len {
        let mut iv = [0u8; 16];
        iv[0..14].copy_from_slice(master_salt);
        iv[14] = label ^ (n >> 8) as u8;
        iv[15] = (n & 0xFF) as u8;
        out.extend_from_slice(&aes.encrypt_block(&iv));
        n = n.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn derive_direction(master_key: &[u8; 16], master_salt: &[u8; 14])
    -> ([u8; 16], [u8; 20], [u8; 14]) {
    let e = rfc3711_kdf(master_key, master_salt, LABEL_ENC, 16);
    let a = rfc3711_kdf(master_key, master_salt, LABEL_AUTH, 20);
    let s = rfc3711_kdf(master_key, master_salt, LABEL_SALT, 14);
    let mut enc = [0u8; 16]; enc.copy_from_slice(&e);
    let mut auth = [0u8; 20]; auth.copy_from_slice(&a);
    let mut salt = [0u8; 14]; salt.copy_from_slice(&s);
    (enc, auth, salt)
}

/// 由 X25519 共享密钥派生 SRTP 主密钥/主盐，再按 RFC 3711 KDF 派生会话密钥。
pub fn derive_srtp_keys(shared: &[u8; 32], session_salt: &[u8; 32], is_client: bool) -> SrtpKeys {
    let okm = hkdf_sha256(shared, session_salt, b"lanlink-srtp-v1", 60);
    let mut mk_a = [0u8; 16]; mk_a.copy_from_slice(&okm[0..16]);
    let mut ms_a = [0u8; 14]; ms_a.copy_from_slice(&okm[16..30]);
    let mut mk_b = [0u8; 16]; mk_b.copy_from_slice(&okm[30..46]);
    let mut ms_b = [0u8; 14]; ms_b.copy_from_slice(&okm[46..60]);
    let (a_enc, a_auth, a_salt) = derive_direction(&mk_a, &ms_a);
    let (b_enc, b_auth, b_salt) = derive_direction(&mk_b, &ms_b);
    if is_client {
        SrtpKeys {
            tx_enc: a_enc, tx_auth: a_auth, tx_salt: a_salt,
            rx_enc: b_enc, rx_auth: b_auth, rx_salt: b_salt,
        }
    } else {
        SrtpKeys {
            tx_enc: b_enc, tx_auth: b_auth, tx_salt: b_salt,
            rx_enc: a_enc, rx_auth: a_auth, rx_salt: a_salt,
        }
    }
}

/// RFC 3711 §4.4 IV 构造：IV = (k_s * 2^16) XOR (SSRC * 2^64) XOR (packet_index * 2^16)
pub fn srtp_iv(salt: &[u8; 14], ssrc: u32, packet_index: u64) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0..14].copy_from_slice(salt);
    let s = ssrc.to_be_bytes();
    let p = packet_index.to_be_bytes(); // 高 2 字节为 0（index < 2^48）
    for i in 0..4 { iv[i] ^= s[i]; }
    for i in 0..6 { iv[4 + i] ^= p[2 + i]; }
    iv
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}

pub struct SrtpContext {
    keys: SrtpKeys,
    tx_roc: u32,
    tx_seq: Option<u16>,
    rx_roc: u32,
    rx_max_index: u64,
    rx_bitmap: u64,
}

impl SrtpContext {
    pub fn new(keys: SrtpKeys) -> Self {
        Self {
            keys, tx_roc: 0, tx_seq: None,
            rx_roc: 0, rx_max_index: 0, rx_bitmap: 0,
        }
    }

    /// 保护一个完整 RTP 包，返回带 10 字节认证标签的 SRTP 包。
    pub fn protect(&mut self, rtp: &[u8]) -> Result<Vec<u8>, MediaError> {
        let (hdr, off) = RtpHeader::parse(rtp)?;
        if hdr.payload_type != crate::rtp::RTP_PT_H264 && hdr.payload_type != crate::rtp::RTP_PT_OPUS {
            return Err(MediaError::Malformed(format!("不支持的 RTP PT {}", hdr.payload_type)));
        }
        if let Some(prev) = self.tx_seq {
            if hdr.seq < prev { self.tx_roc = self.tx_roc.wrapping_add(1); }
        }
        self.tx_seq = Some(hdr.seq);
        let index = ((self.tx_roc as u64) << 16) | (hdr.seq as u64);
        let iv = srtp_iv(&self.keys.tx_salt, hdr.ssrc, index);

        let header = &rtp[..off];
        let mut ciphertext = rtp[off..].to_vec();
        aes_ctr_xor(&mut ciphertext, &iv, &self.keys.tx_enc);

        let mut mac_input = Vec::with_capacity(header.len() + ciphertext.len() + 4);
        mac_input.extend_from_slice(header);
        mac_input.extend_from_slice(&ciphertext);
        mac_input.extend_from_slice(&self.tx_roc.to_be_bytes());
        let tag = hmac_sha1(&self.keys.tx_auth, &mac_input);

        let mut out = Vec::with_capacity(header.len() + ciphertext.len() + SRTP_AUTH_TAG_LEN);
        out.extend_from_slice(header);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag[..SRTP_AUTH_TAG_LEN]);
        Ok(out)
    }

    /// 验证并解密 SRTP 包，返回完整 RTP 包（不含认证标签）。
    pub fn unprotect(&mut self, packet: &[u8]) -> Result<Vec<u8>, MediaError> {
        let (hdr, off) = RtpHeader::parse(packet)?;
        if packet.len() < off + SRTP_AUTH_TAG_LEN {
            return Err(MediaError::Malformed("SRTP 包缺少认证标签".into()));
        }
        let ct = &packet[off..packet.len() - SRTP_AUTH_TAG_LEN];
        let tag = &packet[packet.len() - SRTP_AUTH_TAG_LEN..];

        // 序号回绕/乱序下的 ROC 估计
        let mut roc = self.rx_roc;
        let mut index = ((roc as u64) << 16) | (hdr.seq as u64);
        if index.wrapping_add(0x8000) < self.rx_max_index {
            roc = roc.wrapping_add(1);
            index = ((roc as u64) << 16) | (hdr.seq as u64);
        } else if index > self.rx_max_index.wrapping_add(0x8000) && roc > 0 {
            roc = roc.wrapping_sub(1);
            index = ((roc as u64) << 16) | (hdr.seq as u64);
        }

        let iv = srtp_iv(&self.keys.rx_salt, hdr.ssrc, index);
        let mut mac_input = Vec::with_capacity(off + ct.len() + 4);
        mac_input.extend_from_slice(&packet[..off]);
        mac_input.extend_from_slice(ct);
        mac_input.extend_from_slice(&roc.to_be_bytes());
        let expected = hmac_sha1(&self.keys.rx_auth, &mac_input);
        if !constant_time_eq(tag, &expected[..SRTP_AUTH_TAG_LEN]) {
            return Err(MediaError::Crypto("SRTP 认证失败".into()));
        }

        if index > self.rx_max_index {
            let shift = (index - self.rx_max_index).min(64);
            self.rx_bitmap = (self.rx_bitmap << shift) | 1;
            self.rx_max_index = index;
        } else {
            let diff = self.rx_max_index - index;
            if diff >= 64 || (self.rx_bitmap >> diff) & 1 != 0 {
                return Err(MediaError::Replay(format!("丢弃重放 SRTP 包 index={}", index)));
            }
            self.rx_bitmap |= 1u64 << diff;
        }
        self.rx_roc = roc;

        let mut payload = ct.to_vec();
        aes_ctr_xor(&mut payload, &iv, &self.keys.rx_enc);
        let mut out = Vec::with_capacity(off + payload.len());
        out.extend_from_slice(&packet[..off]);
        out.extend_from_slice(&payload);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519;
    use crate::rtp::build_rtp;

    fn pair() -> (SrtpContext, SrtpContext) {
        let a = [7u8; 32];
        let b = [8u8; 32];
        let base = [9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
        let shared = x25519(&a, &x25519(&b, &base));
        let salt = [9u8; 32];
        (SrtpContext::new(derive_srtp_keys(&shared, &salt, true)),
         SrtpContext::new(derive_srtp_keys(&shared, &salt, false)))
    }

    #[test]
    fn protect_unprotect_and_tamper() {
        let (mut tx, mut rx) = pair();
        let rtp = build_rtp(1, 90000, 0xCAFE, true, crate::rtp::RTP_PT_H264, &[0x65, 0xAA, 0xBB]);
        let srtp = tx.protect(&rtp).unwrap();
        assert_eq!(srtp.len(), rtp.len() + SRTP_AUTH_TAG_LEN);
        let out = rx.unprotect(&srtp).unwrap();
        assert_eq!(out, rtp);
        let mut bad = srtp.clone();
        bad[12] ^= 1;
        assert!(matches!(rx.unprotect(&bad), Err(MediaError::Crypto(_))));
        assert!(matches!(rx.unprotect(&srtp), Err(MediaError::Replay(_))));
    }
}
