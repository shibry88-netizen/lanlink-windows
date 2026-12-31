//! RTX/NACK 重传机制与接收端反馈（应用层加密反馈通道承载，语义等价 RFC 4585/4588）。
//! 视频与音频各自维护独立序号空间与 NackTracker。

use crate::dtls::MediaError;
use std::collections::{HashMap, HashSet, VecDeque};

pub const NACK_MAX_SEQS: usize = 64;
pub const NACK_WAIT_MS: u64 = 30;
pub const NACK_INTERVAL_MS: u64 = 25;
pub const RTX_DEADLINE_MS: u64 = 180;
pub const RTX_MAX_RETRIES: u8 = 3;
pub const RTX_MAX_CACHE: usize = 128;
pub const RTX_MAX_AGE_MS: u64 = 1500;

#[derive(Debug, Clone)]
pub struct RtxCacheEntry {
    pub rtp: Vec<u8>,
    pub timestamp: u32,
    pub sent_ms: u64,
    pub retransmits: u8,
}

/// 发送端 RTP 包缓存，收到 NACK 后按原 seq/原 SSRC 重传（RTX）。
#[derive(Debug)]
pub struct RtxCache {
    entries: HashMap<u16, RtxCacheEntry>,
    order: VecDeque<u16>,
    max_keep: usize,
}

impl RtxCache {
    pub fn new(max_keep: usize) -> Self {
        Self { entries: HashMap::new(), order: VecDeque::new(), max_keep: max_keep.max(16) }
    }

    pub fn store(&mut self, seq: u16, rtp: Vec<u8>, timestamp: u32, now_ms: u64) {
        self.entries.insert(seq, RtxCacheEntry { rtp, timestamp, sent_ms: now_ms, retransmits: 0 });
        self.order.push_back(seq);
        self.prune(now_ms, RTX_MAX_AGE_MS);
        while self.order.len() > self.max_keep {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
    }

    pub fn retrieve(&mut self, seq: u16, now_ms: u64) -> Option<Vec<u8>> {
        let entry = self.entries.get_mut(&seq)?;
        if now_ms.saturating_sub(entry.sent_ms) > RTX_MAX_AGE_MS {
            return None;
        }
        entry.retransmits = entry.retransmits.saturating_add(1);
        Some(entry.rtp.clone())
    }

    pub fn prune(&mut self, now_ms: u64, max_age_ms: u64) {
        while let Some(&seq) = self.order.front() {
            let expired = self.entries.get(&seq)
                .map(|e| now_ms.saturating_sub(e.sent_ms) > max_age_ms)
                .unwrap_or(true);
            if !expired { break; }
            self.order.pop_front();
            self.entries.remove(&seq);
        }
    }

    pub fn len(&self) -> usize { self.entries.len() }
}

/// 接收端丢失检测与 NACK 生成。
/// 乱序包在 NACK_WAIT_MS 内可被补齐（不误触发 NACK）；超期未补则请求 RTX，
/// 超过 RTX_DEADLINE_MS 或重传次数耗尽则计入最终丢包并上报自适应控制器。
#[derive(Debug)]
pub struct NackTracker {
    expected: u16,
    pending: HashMap<u16, (u64, u8)>, // seq -> (first_seen_ms, retries)
    buffered: HashSet<u16>,           // 乱序提前到达、等待空缺补齐的包
    last_nack_ms: u64,
    wait_ms: u64,
    interval_ms: u64,
    recovered: u64,
    lost: u64,
    received: u64,
}

impl NackTracker {
    pub fn new(expected: u16, wait_ms: u64, interval_ms: u64) -> Self {
        Self {
            expected, pending: HashMap::new(), buffered: HashSet::new(), last_nack_ms: 0,
            wait_ms, interval_ms, recovered: 0, lost: 0, received: 0,
        }
    }

    /// 收到一个 RTP 包；返回本时刻应发出的 NACK 序列（可能为空）。
    pub fn on_packet(&mut self, seq: u16, now_ms: u64) -> Result<Vec<u16>, MediaError> {
        self.received = self.received.saturating_add(1);
        if self.pending.remove(&seq).is_some() {
            // 该包此前被判定缺失并已请求重传，属于 NACK 后成功恢复
            self.recovered = self.recovered.saturating_add(1);
        }
        if seq == self.expected {
            self.expected = self.expected.wrapping_add(1);
            self.advance_contiguous();
        } else {
            let forward = seq.wrapping_sub(self.expected);
            if forward > 0 && (forward as usize) <= NACK_MAX_SEQS {
                self.buffered.insert(seq);
                // 记录 expected..seq 之间所有缺失包
                for i in 0..forward {
                    let missing = self.expected.wrapping_add(i);
                    self.pending.entry(missing).or_insert((now_ms, 0));
                }
            }
        }
        Ok(self.maybe_nack(now_ms))
    }

    /// 连续推进 expected，跳过此前乱序到达并缓存的包（不计入 NACK 恢复数）。
    fn advance_contiguous(&mut self) {
        while self.buffered.remove(&self.expected) {
            self.expected = self.expected.wrapping_add(1);
        }
    }

    /// 周期调用（建议每 10ms）：返回 (需要发送的 NACK, 判定为不可恢复的丢失 seq)。
    pub fn on_tick(&mut self, now_ms: u64) -> (Vec<u16>, Vec<u16>) {
        let mut expired = Vec::new();
        for (&seq, (first_seen, retries)) in self.pending.iter() {
            if now_ms.saturating_sub(*first_seen) >= RTX_DEADLINE_MS
                || *retries >= RTX_MAX_RETRIES
            {
                expired.push(seq);
            }
        }
        expired.sort_unstable();
        for seq in &expired {
            self.pending.remove(seq);
            self.buffered.remove(seq);
            self.lost = self.lost.saturating_add(1);
        }
        // 推进 expected 越过已放弃或已提前到达的包
        for _ in 0..=NACK_MAX_SEQS {
            if self.pending.contains_key(&self.expected) { break; }
            if expired.contains(&self.expected) || self.buffered.remove(&self.expected) {
                self.expected = self.expected.wrapping_add(1);
            } else { break; }
        }
        (self.maybe_nack(now_ms), expired)
    }

    fn maybe_nack(&mut self, now_ms: u64) -> Vec<u16> {
        if self.pending.is_empty() { return Vec::new(); }
        if now_ms.saturating_sub(self.last_nack_ms) < self.interval_ms { return Vec::new(); }
        let mut candidates: Vec<(u16, u64)> = self.pending.iter()
            .filter(|(_, (first_seen, retries))| {
                now_ms.saturating_sub(*first_seen) >= self.wait_ms && *retries < RTX_MAX_RETRIES
            })
            .map(|(&seq, &(first_seen, _))| (seq, first_seen))
            .collect();
        if candidates.is_empty() { return Vec::new(); }
        candidates.sort_by_key(|x| (x.1, x.0));
        self.last_nack_ms = now_ms;
        let out: Vec<u16> = candidates.into_iter().take(NACK_MAX_SEQS).map(|x| x.0).collect();
        for seq in &out {
            if let Some(entry) = self.pending.get_mut(seq) {
                entry.1 = entry.1.saturating_add(1);
            }
        }
        out
    }

    /// 滑动窗口残余丢包率 = lost / (received + lost)，用于弱网判定。
    pub fn loss_ratio(&self) -> f64 {
        let total = self.received + self.lost;
        if total == 0 { 0.0 } else { self.lost as f64 / total as f64 }
    }

    pub fn recovered(&self) -> u64 { self.recovered }
    pub fn lost(&self) -> u64 { self.lost }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaFeedback {
    pub is_audio: bool,
    pub nack_seqs: Vec<u16>,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub loss_ratio: f64,
    pub freeze_count: u32,
    pub rendered_fps: u32,
    pub bwe_bps: u64,
    pub decode_ms: u32,
    pub channel_id: u32,
}

impl MediaFeedback {
    pub fn video(seqs: Vec<u16>) -> Self {
        Self { is_audio: false, nack_seqs: seqs, ..Default::default() }
    }

    pub fn to_json(&self) -> lanlink_core::json::JsonValue {
        use lanlink_core::json::JsonValue;
        let mut obj = JsonValue::obj();
        let _ = obj.insert("kind", JsonValue::Str(if self.is_audio { "audio" } else { "video" }.into()));
        let _ = obj.insert("nack_seqs", JsonValue::Arr(
            self.nack_seqs.iter().map(|s| JsonValue::Num(*s as f64)).collect()));
        let _ = obj.insert("rtt_ms", JsonValue::Num(self.rtt_ms as f64));
        let _ = obj.insert("jitter_ms", JsonValue::Num(self.jitter_ms as f64));
        let _ = obj.insert("loss_ratio", JsonValue::Num(self.loss_ratio));
        let _ = obj.insert("freeze_count", JsonValue::Num(self.freeze_count as f64));
        let _ = obj.insert("rendered_fps", JsonValue::Num(self.rendered_fps as f64));
        let _ = obj.insert("bwe_bps", JsonValue::Num(self.bwe_bps as f64));
        let _ = obj.insert("decode_ms", JsonValue::Num(self.decode_ms as f64));
        let _ = obj.insert("channel_id", JsonValue::Num(self.channel_id as f64));
        obj
    }

    pub fn from_json(v: &lanlink_core::json::JsonValue) -> Option<Self> {
        use lanlink_core::json::JsonValue;
        let num = |k: &str| -> f64 { v.get(k).and_then(JsonValue::as_u64).unwrap_or(0) as f64 };
        let nack = match v.get("nack_seqs") {
            Some(JsonValue::Arr(a)) => a.iter().filter_map(|x| x.as_u64().map(|n| n as u16)).collect(),
            _ => Vec::new(),
        };
        Some(Self {
            is_audio: v.get("kind").and_then(JsonValue::as_str) == Some("audio"),
            nack_seqs: nack,
            rtt_ms: num("rtt_ms") as u32,
            jitter_ms: num("jitter_ms") as u32,
            loss_ratio: v.get("loss_ratio").and_then(|x| match x {
                JsonValue::Num(n) => Some(*n), _ => None,
            }).unwrap_or(0.0),
            freeze_count: num("freeze_count") as u32,
            rendered_fps: num("rendered_fps") as u32,
            bwe_bps: num("bwe_bps") as u64,
            decode_ms: num("decode_ms") as u32,
            channel_id: num("channel_id") as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtx_cache_stores_and_retrieves() {
        let mut cache = RtxCache::new(8);
        let rtp = vec![0x80, 0x60, 0, 1];
        cache.store(1, rtp.clone(), 90000, 1000);
        assert_eq!(cache.retrieve(1, 1100), Some(rtp));
        assert_eq!(cache.retrieve(1, 1000 + RTX_MAX_AGE_MS + 1), None);
    }

    #[test]
    fn nack_reorders_without_false_positive_then_recovers() {
        let mut t = NackTracker::new(1, NACK_WAIT_MS, NACK_INTERVAL_MS);
        // 包 3 先到，包 1/2 缺失但尚未超过 wait_ms -> 不 NACK
        assert!(t.on_packet(3, 1000).unwrap().is_empty());
        // 30ms 后仍缺 1/2 -> 生成 NACK
        let nacks = t.on_packet(4, 1035).unwrap();
        assert_eq!(nacks, vec![1, 2]);
        // RTX 重传包 1、2 到达 -> 连续推进到 5，恢复计数 +2
        assert!(t.on_packet(1, 1050).unwrap().is_empty());
        assert!(t.on_packet(2, 1055).unwrap().is_empty());
        assert_eq!(t.recovered(), 2);
        assert_eq!(t.loss_ratio(), 0.0);
    }

    #[test]
    fn nack_expired_packet_counts_as_loss() {
        let mut t = NackTracker::new(1, NACK_WAIT_MS, NACK_INTERVAL_MS);
        t.on_packet(3, 0).unwrap();
        let (_, expired) = t.on_tick(RTX_DEADLINE_MS + 10);
        assert_eq!(expired, vec![1, 2]);
        assert_eq!(t.lost(), 2);
        assert!(t.loss_ratio() > 0.0);
    }

    #[test]
    fn feedback_roundtrip() {
        let fb = MediaFeedback { is_audio: true, nack_seqs: vec![7, 9], rtt_ms: 42,
            loss_ratio: 0.03, channel_id: 2, ..Default::default() };
        let parsed = MediaFeedback::from_json(&fb.to_json()).unwrap();
        assert_eq!(parsed, fb);
    }
}
