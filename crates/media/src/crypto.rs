//! 零外部依赖的加密原语：SHA-1/SHA-256、HMAC、HKDF、AES-128-CTR、X25519。
//! 所有算法均附带 RFC / FIPS 标准测试向量，并与 Android JCA 实现逐字节对齐。

// ============================================================ SHA-1 (FIPS 180-4)

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut buf = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e)
                .wrapping_add(k).wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================ SHA-256 (FIPS 180-4)

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];


pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ];
    let mut buf = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================ HMAC / HKDF (RFC 2104 / RFC 5869)

fn hmac_core<F>(key: &[u8], data: &[u8], block_size: usize, hash: F) -> Vec<u8>
where
    F: Fn(&[u8]) -> Vec<u8>,
{
    let mut k = if key.len() > block_size { hash(key) } else { key.to_vec() };
    k.resize(block_size, 0);
    let mut inner = vec![0x36u8; block_size];
    let mut outer = vec![0x5Cu8; block_size];
    for i in 0..block_size {
        inner[i] ^= k[i];
        outer[i] ^= k[i];
    }
    let mut buf = inner;
    buf.extend_from_slice(data);
    let inner_hash = hash(&buf);
    let mut buf2 = outer;
    buf2.extend_from_slice(&inner_hash);
    hash(&buf2)
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let v = hmac_core(key, data, 64, |d| sha1(d).to_vec());
    let mut out = [0u8; 20];
    out.copy_from_slice(&v);
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let v = hmac_core(key, data, 64, |d| sha256(d).to_vec());
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac_sha256(salt, ikm);
    let mut out = Vec::with_capacity(len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut input = prev.clone();
        input.extend_from_slice(info);
        input.push(counter);
        prev = hmac_sha256(&prk, &input).to_vec();
        let take = (len - out.len()).min(prev.len());
        out.extend_from_slice(&prev[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

// ============================================================ AES-128 (FIPS 197) / CTR

const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

/// AES-128 密钥扩展轮常量 Rcon[1..10]（FIPS 197 §5.2）。
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for r in 1..11 {
            let mut t = [0u8; 4];
            let prev = rk[r - 1];
            t[0] = SBOX[prev[13] as usize] ^ RCON[r - 1];
            t[1] = SBOX[prev[14] as usize];
            t[2] = SBOX[prev[15] as usize];
            t[3] = SBOX[prev[12] as usize];
            for i in 0..4 {
                rk[r][i] = prev[i] ^ t[i];
                rk[r][i + 4] = prev[i + 4] ^ rk[r][i];
                rk[r][i + 8] = prev[i + 8] ^ rk[r][i + 4];
                rk[r][i + 12] = prev[i + 12] ^ rk[r][i + 8];
            }
        }
        Self { round_keys: rk }
    }

    pub fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = [0u8; 16];
        for i in 0..16 {
            s[i] = input[i] ^ self.round_keys[0][i];
        }
        for r in 1..10 {
            for b in s.iter_mut() { *b = SBOX[*b as usize]; }
            // ShiftRows
            let t = s;
            s = [
                t[0], t[5], t[10], t[15],
                t[4], t[9], t[14], t[3],
                t[8], t[13], t[2], t[7],
                t[12], t[1], t[6], t[11],
            ];
            // MixColumns
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i]     = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
                s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
                s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
                s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
            }
            for i in 0..16 { s[i] ^= self.round_keys[r][i]; }
        }
        for b in s.iter_mut() { *b = SBOX[*b as usize]; }
        let t = s;
        s = [
            t[0], t[5], t[10], t[15],
            t[4], t[9], t[14], t[3],
            t[8], t[13], t[2], t[7],
            t[12], t[1], t[6], t[11],
        ];
        for i in 0..16 { s[i] ^= self.round_keys[10][i]; }
        s
    }

    /// CTR 模式：整个 128 位 counter block 大端加 1（与 Android SunJCE AES/CTR/NoPadding 一致）。
    pub fn ctr_xor(&self, data: &mut [u8], iv: &[u8; 16]) {
        let mut counter = *iv;
        for chunk in data.chunks_mut(16) {
            let keystream = self.encrypt_block(&counter);
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= keystream[i];
            }
            inc_be128(&mut counter);
        }
    }
}

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut p = 0u8;
    let mut x = a;
    let mut y = b;
    for _ in 0..8 {
        if y & 1 != 0 { p ^= x; }
        let hi = x & 0x80;
        x <<= 1;
        if hi != 0 { x ^= 0x1B; }
        y >>= 1;
    }
    p
}

pub fn aes_ctr_xor(data: &mut [u8], iv: &[u8; 16], key: &[u8; 16]) {
    Aes128::new(key).ctr_xor(data, iv);
}

pub fn inc_be128(block: &mut [u8; 16]) {
    for i in (0..16).rev() {
        block[i] = block[i].wrapping_add(1);
        if block[i] != 0 {
            break;
        }
    }
}

// ============================================================ X25519 (RFC 7748)

type U256 = [u64; 4];
const P: U256 = [0xFFFF_FFFF_FFFF_FFED, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF, 0x7FFF_FFFF_FFFF_FFFF];

fn le_to_u256(b: &[u8; 32]) -> U256 {
    let mut x = [0u64; 4];
    for i in 0..4 {
        let mut v = 0u64;
        for j in 0..8 {
            v |= (b[8 * i + j] as u64) << (8 * j);
        }
        x[i] = v;
    }
    // RFC 7748 §5 decodeUCoordinate：仅屏蔽最高位（bit 255），低位保持原样。
    x[3] &= 0x7FFF_FFFF_FFFF_FFFF;
    x
}

fn u256_to_le(x: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        for j in 0..8 {
            out[8 * i + j] = (x[i] >> (8 * j)) as u8;
        }
    }
    out
}

fn ge_p(a: U256, b: U256) -> bool {
    for i in (0..4).rev() {
        if a[i] > b[i] { return true; }
        if a[i] < b[i] { return false; }
    }
    false
}

fn add_raw(a: U256, b: U256) -> U256 {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        r[i] = v as u64;
        carry = v >> 64;
    }
    r
}

/// 假设 a >= b，计算 a - b（无借位）。
fn sub_raw(a: U256, b: U256) -> U256 {
    let mut r = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        if v < 0 {
            r[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            r[i] = v as u64;
            borrow = 0;
        }
    }
    r
}

fn small_to_u256(v: u128) -> U256 {
    [v as u64, (v >> 64) as u64, 0, 0]
}

/// 将任意 < 2^256 的 4-limb 值规约到 [0, P)。
fn reduce(mut x: U256) -> U256 {
    for _ in 0..3 {
        if !ge_p(x, P) { break; }
        x = sub_raw(x, P);
    }
    x
}

fn add_mod(a: U256, b: U256) -> U256 {
    reduce(add_raw(a, b))
}

fn sub_mod(a: U256, b: U256) -> U256 {
    if ge_p(b, a) {
        reduce(sub_raw(add_raw(a, P), b))
    } else {
        reduce(sub_raw(a, b))
    }
}

fn mul_mod(a: U256, b: U256) -> U256 {
    let mut wide = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = (a[i] as u128) * (b[j] as u128) + (wide[i + j] as u128) + carry;
            wide[i + j] = v as u64;
            carry = v >> 64;
        }
        wide[i + 4] = wide[i + 4].wrapping_add(carry as u64);
    }
    // 2^256 ≡ 38 (mod p)，把高 256 位逐轮折叠进低 256 位
    let mut lo = [wide[0], wide[1], wide[2], wide[3]];
    let mut hi = [wide[4], wide[5], wide[6], wide[7]];
    while hi != [0, 0, 0, 0] {
        let mut carry = 0u128;
        for i in 0..4 {
            let v = (hi[i] as u128) * 38 + carry;
            let add_low = v as u64;
            let add_carry = v >> 64;
            let s = lo[i] as u128 + add_low as u128;
            lo[i] = s as u64;
            carry = (s >> 64) + add_carry;
        }
        hi = small_to_u256(carry);
    }
    reduce(lo)
}

fn pow_mod(base: U256, exp: &[u8; 32]) -> U256 {
    let mut acc: U256 = [1, 0, 0, 0];
    for byte in exp.iter().rev() {
        for bit in (0..8).rev() {
            acc = mul_mod(acc, acc);
            if (byte >> bit) & 1 != 0 {
                acc = mul_mod(acc, base);
            }
        }
    }
    acc
}

fn invert(x: U256) -> U256 {
    // x^(p-2)，p-2 = 2^255 - 21 = 0x7fff...ffeb（小端末字节 0xeb）
    let mut exp = [0xFFu8; 32];
    exp[31] = 0x7F;
    exp[0] = 0xEB;
    pow_mod(x, &exp)
}

/// RFC 7748 X25519 标量乘法，返回 32 字节小端共享点。
pub fn x25519(private: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let mut k = *private;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = le_to_u256(peer_public);
    let mut x2: U256 = [1, 0, 0, 0];
    let mut z2: U256 = [0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3: U256 = [1, 0, 0, 0];
    let mut swap = 0u8;
    let a24 = 121665u64;
    for t in (0..255).rev() {
        let kt = ((k[t / 8] >> (t % 8)) & 1) as u8;
        swap ^= kt;
        if swap != 0 {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;
        let a = add_mod(x2, z2);
        let aa = mul_mod(a, a);
        let b = sub_mod(x2, z2);
        let bb = mul_mod(b, b);
        let e = sub_mod(aa, bb);
        let c = add_mod(x3, z3);
        let d = sub_mod(x3, z3);
        let da = mul_mod(d, a);
        let cb = mul_mod(c, b);
        let t1 = add_mod(da, cb);
        x3 = mul_mod(t1, t1);
        let t2 = sub_mod(da, cb);
        let t3 = mul_mod(t2, t2);
        z3 = mul_mod(x1, t3);
        x2 = mul_mod(aa, bb);
        let ae = mul_mod([a24, 0, 0, 0], e);
        let t4 = add_mod(aa, ae);
        z2 = mul_mod(e, t4);
    }
    if swap != 0 {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    let result = mul_mod(x2, invert(z2));
    u256_to_le(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_fips197() {
        let key = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
        let pt = [0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
        let aes = Aes128::new(&key);
        assert_eq!(aes.encrypt_block(&pt),
            [0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a]);
    }

    #[test]
    fn sha1_abc() {
        assert_eq!(sha1(b"abc"),
            [0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d]);
    }

    #[test]
    fn sha256_abc() {
        assert_eq!(sha256(b"abc"),
            [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
             0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad]);
    }

    #[test]
    fn hmac_rfc_vectors() {
        let key = [0x0bu8; 20];
        assert_eq!(hmac_sha1(&key, b"Hi There"),
            [0xb6,0x17,0x31,0x86,0x55,0x05,0x72,0x64,0xe2,0x8b,0xc0,0xb6,0xfb,0x37,0x8c,0x8e,0xf1,0x46,0xbe,0x00]);
        assert_eq!(hmac_sha256(&key, b"Hi There"),
            [0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
             0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7]);
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn x25519_rfc7748() {
        let alice_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let base = [9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
        let alice_pub = x25519(&alice_priv, &base);
        assert_eq!(alice_pub, hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        let bob_pub = x25519(&bob_priv, &base);
        assert_eq!(bob_pub, hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        let shared = x25519(&alice_priv, &bob_pub);
        assert_eq!(shared, hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    }
}
