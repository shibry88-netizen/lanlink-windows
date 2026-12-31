//! 弱网判定与降级/恢复状态机。
//! 关键约束：用户原设置（preferred_level）永不被降级覆盖；网络恢复后必须弹出确认弹窗，
//! 仅在用户明确确认后才恢复到原分辨率与刷新率。

use crate::now_ms;
use crate::rtx::MediaFeedback;
use lanlink_core::TIERS;

pub const STARTUP_GRACE_MS: u64 = 3000;
pub const DEGRADE_HOLD_MS: u64 = 2000;
pub const DEGRADE_COOLDOWN_MS: u64 = 5000;
pub const RECOVERY_HOLD_MS: u64 = 8000;
pub const LOSS_DEGRADE: f64 = 0.03;
pub const LOSS_SEVERE: f64 = 0.08;
pub const RTT_DEGRADE_MS: u32 = 80;
pub const JITTER_DEGRADE_MS: u32 = 30;
pub const FREEZE_DEGRADE: u32 = 2;
pub const BWE_LOW_FACTOR: f64 = 0.75;
pub const RECOVERY_BWE_FACTOR: f64 = 1.35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Starting,
    Normal,
    Degraded,
    AwaitUserConfirm,
    UserDeclined,
    Restoring,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecoveryPromptData {
    pub prompt_id: u32,
    pub preferred_level: u32,
    pub active_level: u32,
    pub stable_seconds: u32,
    pub bwe_bps: u64,
    pub loss_ratio: f64,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HealthAction {
    None,
    Downgrade { from: u32, to: u32, reason: String },
    EmitRecoveryPrompt(RecoveryPromptData),
    Restore { from: u32, to: u32 },
    SuggestChannelSwitch,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HealthMetrics {
    pub bwe_bps: u64,
    pub loss_ratio: f64,
    pub rtt_ms: u32,
    pub jitter_ms: u32,
    pub encode_ms: f64,
    pub freeze_count: u32,
    pub rendered_fps: u32,
    pub decode_ms: u32,
}

impl HealthMetrics {
    pub fn from_feedback(fb: &MediaFeedback, encode_ms: f64) -> Self {
        Self {
            bwe_bps: fb.bwe_bps,
            loss_ratio: fb.loss_ratio,
            rtt_ms: fb.rtt_ms,
            jitter_ms: fb.jitter_ms,
            encode_ms,
            freeze_count: fb.freeze_count,
            rendered_fps: fb.rendered_fps,
            decode_ms: fb.decode_ms,
        }
    }
}

pub struct NetworkHealthMonitor {
    pub state: HealthState,
    /// 用户在设置中选定的分辨率/刷新率档位，降级过程绝不改写
    pub preferred_level: u32,
    pub active_level: u32,
    started_ms: Option<u64>,
    bad_since_ms: Option<u64>,
    good_since_ms: Option<u64>,
    last_degrade_ms: Option<u64>,
    prompt_id: u32,
    declined_cycle: bool,
}

impl NetworkHealthMonitor {
    pub fn new(preferred_level: u32) -> Self {
        let l = preferred_level.min((TIERS.len() - 1) as u32);
        Self {
            state: HealthState::Starting,
            preferred_level: l,
            active_level: l,
            started_ms: None,
            bad_since_ms: None,
            good_since_ms: None,
            last_degrade_ms: None,
            prompt_id: 0,
            declined_cycle: false,
        }
    }

    /// 仅在 Normal 状态允许修改用户原设置；降级/待确认期间禁止覆盖。
    pub fn set_preferred_level(&mut self, level: u32) -> bool {
        if self.state != HealthState::Normal { return false; }
        self.preferred_level = level.min((TIERS.len() - 1) as u32);
        self.active_level = self.preferred_level;
        true
    }

    fn bad_reasons(&self, m: &HealthMetrics) -> Vec<&'static str> {
        let tier = TIERS[self.active_level as usize];
        let mut reasons = Vec::new();
        if m.bwe_bps > 0 && (m.bwe_bps as f64) < (tier.min_bps as f64) * BWE_LOW_FACTOR {
            reasons.push("bwe");
        }
        if m.loss_ratio > LOSS_DEGRADE { reasons.push("loss"); }
        if m.rtt_ms > RTT_DEGRADE_MS || m.jitter_ms > JITTER_DEGRADE_MS { reasons.push("rtt_jitter"); }
        if m.freeze_count >= FREEZE_DEGRADE { reasons.push("freeze"); }
        if m.rendered_fps > 0 && (m.rendered_fps as f32) < (tier.fps as f32) * 0.7 {
            reasons.push("fps");
        }
        let budget_ms = 1000.0 / tier.fps as f64;
        if m.encode_ms > budget_ms * 1.5 { reasons.push("encode"); }
        reasons
    }

    fn is_severe(&self, m: &HealthMetrics) -> bool {
        m.loss_ratio > LOSS_SEVERE || m.freeze_count >= 3
    }

    fn is_stable_for_preferred(&self, m: &HealthMetrics) -> bool {
        let pref = TIERS[self.preferred_level as usize];
        m.loss_ratio < 0.005
            && m.rtt_ms < 50
            && m.jitter_ms < 15
            && m.freeze_count == 0
            && m.bwe_bps >= (pref.min_bps as f64 * RECOVERY_BWE_FACTOR) as u64
            && m.rendered_fps >= (pref.fps as f32 * 0.9) as u32
            && m.encode_ms < (1000.0 / pref.fps as f64) * 0.8
    }

    /// 每秒调用一次；返回本周期应执行的动作（绝不自动恢复原档位）。
    pub fn update(&mut self, m: &HealthMetrics, now_ms: u64) -> HealthAction {
        let start = *self.started_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(start) < STARTUP_GRACE_MS {
            self.state = HealthState::Starting;
            return HealthAction::None;
        }
        if self.state == HealthState::Starting {
            self.state = HealthState::Normal;
        }

        if self.state == HealthState::AwaitUserConfirm || self.state == HealthState::Restoring {
            return HealthAction::None; // 等待用户弹窗决策，禁止自动动作
        }

        let reasons = self.bad_reasons(m);
        let severe = self.is_severe(m);
        let degraded = self.active_level < self.preferred_level;

        // 降档判定：需 ≥2 个弱网指标同时成立，或 1 个严重指标，且持续 DEGRADE_HOLD_MS
        let in_cooldown = self.last_degrade_ms
            .map(|t| now_ms.saturating_sub(t) < DEGRADE_COOLDOWN_MS)
            .unwrap_or(false);
        if (reasons.len() >= 2 || severe) && !in_cooldown && self.active_level > 0 {
            if self.bad_since_ms.is_none() { self.bad_since_ms = Some(now_ms); }
            if now_ms.saturating_sub(self.bad_since_ms.unwrap_or(now_ms)) >= DEGRADE_HOLD_MS {
                self.bad_since_ms = None;
                self.good_since_ms = None;
                // 先降帧率保分辨率（L3→L2），再降分辨率
                let next = self.active_level - 1;
                let from = self.active_level;
                self.active_level = next;
                self.state = HealthState::Degraded;
                self.last_degrade_ms = Some(now_ms);
                self.declined_cycle = false;
                return HealthAction::Downgrade {
                    from, to: next, reason: reasons.join("+"),
                };
            }
        } else {
            self.bad_since_ms = None;
        }

        // 严重丢包但未到降档冷却期时，建议先做主备通道热切换
        if severe && in_cooldown && self.state == HealthState::Degraded {
            return HealthAction::SuggestChannelSwitch;
        }

        // 恢复判定：仅当已降级且用户未拒绝本周期，稳定 RECOVERY_HOLD_MS 后发起确认请求
        if degraded && !self.declined_cycle && self.is_stable_for_preferred(m) {
            if self.good_since_ms.is_none() { self.good_since_ms = Some(now_ms); }
            let stable = now_ms.saturating_sub(self.good_since_ms.unwrap_or(now_ms));
            if stable >= RECOVERY_HOLD_MS {
                self.good_since_ms = None;
                self.state = HealthState::AwaitUserConfirm;
                self.prompt_id = self.prompt_id.wrapping_add(1);
                return HealthAction::EmitRecoveryPrompt(RecoveryPromptData {
                    prompt_id: self.prompt_id,
                    preferred_level: self.preferred_level,
                    active_level: self.active_level,
                    stable_seconds: (stable / 1000) as u32,
                    bwe_bps: m.bwe_bps,
                    loss_ratio: m.loss_ratio,
                    rtt_ms: m.rtt_ms,
                });
            }
        } else {
            self.good_since_ms = None;
        }
        HealthAction::None
    }

    /// 处理用户对恢复弹窗的明确答复；仅 accept=true 且 prompt_id 匹配才恢复原档位。
    pub fn on_user_decision(&mut self, prompt_id: u32, accept: bool) -> HealthAction {
        if self.state != HealthState::AwaitUserConfirm || prompt_id != self.prompt_id {
            return HealthAction::None;
        }
        if !accept {
            self.state = HealthState::UserDeclined;
            self.declined_cycle = true;
            return HealthAction::None; // 保持当前降级档位，本周期不再提示
        }
        self.state = HealthState::Restoring;
        HealthAction::Restore { from: self.active_level, to: self.preferred_level }
    }

    pub fn complete_restore(&mut self) {
        if self.state == HealthState::Restoring {
            self.active_level = self.preferred_level;
            self.state = HealthState::Normal;
            self.good_since_ms = None;
            self.bad_since_ms = None;
            self.last_degrade_ms = Some(now_ms()); // 恢复后进入冷却，防立即再降档
        }
    }

    /// 手动恢复入口（用户主动点击「恢复原设置」时）。
    pub fn manual_restore(&mut self) -> HealthAction {
        if self.active_level == self.preferred_level { return HealthAction::None; }
        self.state = HealthState::Restoring;
        HealthAction::Restore { from: self.active_level, to: self.preferred_level }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad() -> HealthMetrics {
        HealthMetrics { bwe_bps: 5_000_000, loss_ratio: 0.04, rtt_ms: 95,
            jitter_ms: 35, encode_ms: 9.0, freeze_count: 0, rendered_fps: 60, decode_ms: 10 }
    }
    fn good() -> HealthMetrics {
        HealthMetrics { bwe_bps: 26_000_000, loss_ratio: 0.0, rtt_ms: 8,
            jitter_ms: 3, encode_ms: 6.0, freeze_count: 0, rendered_fps: 60, decode_ms: 6 }
    }

    #[test]
    fn startup_grace_prevents_false_degrade() {
        let mut h = NetworkHealthMonitor::new(4);
        assert_eq!(h.update(&bad(), 1000), HealthAction::None);
        assert_eq!(h.state, HealthState::Starting);
        assert_eq!(h.update(&bad(), 3500), HealthAction::None); // 2500ms 仍在 3000ms 保护期内
    }

    #[test]
    fn degrade_requires_sustained_multi_metric_then_asks_before_restore() {
        let mut h = NetworkHealthMonitor::new(3); // 用户原设置 1080p60
        let t0 = 10_000;
        let _ = h.update(&good(), t0); // 结束保护期
        // 单指标不足 2s 不降档
        h.update(&HealthMetrics { loss_ratio: 0.04, ..good() }, t0 + 1000);
        assert_eq!(h.active_level, 3);
        // 启动保护 3s（t0+3000 结束）+ 多指标持续 2s -> t0+5000 降档到 L2（保 1080p 分辨率，降到 30fps）
        let mut downgrade = None;
        for t in (t0 + 2000..=t0 + 6000).step_by(1000) {
            let act = h.update(&bad(), t);
            if matches!(act, HealthAction::Downgrade { .. }) {
                downgrade = Some(act);
                break;
            }
        }
        assert_eq!(downgrade, Some(HealthAction::Downgrade { from: 3, to: 2, reason: "bwe+loss+rtt_jitter".into() }));
        assert_eq!(h.preferred_level, 3, "用户原设置不得被降级覆盖");
        assert_eq!(h.active_level, 2);

        // 恢复稳定 8s -> 仅弹窗，不自动恢复
        let mut prompt = None;
        for t in (t0 + 10_000..=t0 + 30_000).step_by(1000) {
            if let HealthAction::EmitRecoveryPrompt(p) = h.update(&good(), t) { prompt = Some(p); break; }
        }
        let p = prompt.expect("稳定后应发起恢复确认弹窗");
        assert_eq!(p.preferred_level, 3);
        assert_eq!(p.active_level, 2);
        assert_eq!(h.active_level, 2, "未经用户确认不得恢复");

        // 用户拒绝 -> 保持降级档位，本周期不再提示
        assert_eq!(h.on_user_decision(p.prompt_id, false), HealthAction::None);
        assert_eq!(h.state, HealthState::UserDeclined);
        for t in (t0 + 31_000..=t0 + 45_000).step_by(1000) {
            assert!(!matches!(h.update(&good(), t), HealthAction::EmitRecoveryPrompt(_)));
        }

        // 再次降级后重置拒绝标记，可再次弹窗；这次用户确认 -> 恢复原档位
        h.active_level = 1;
        h.state = HealthState::Degraded;
        h.declined_cycle = false;
        let mut p2 = None;
        for t in (t0 + 46_000..=t0 + 60_000).step_by(1000) {
            if let HealthAction::EmitRecoveryPrompt(p) = h.update(&good(), t) { p2 = Some(p); break; }
        }
        let p2 = p2.unwrap();
        assert_eq!(h.on_user_decision(p2.prompt_id, true), HealthAction::Restore { from: 1, to: 3 });
        h.complete_restore();
        assert_eq!(h.active_level, 3);
        assert_eq!(h.state, HealthState::Normal);
    }
}
