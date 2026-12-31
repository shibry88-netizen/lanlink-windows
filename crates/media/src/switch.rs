//! 多媒体通道热备切换（Make-before-break）。
//! 主备两条 DTLS/SRTP 通道同时预热，切换时进入双发窗口，接收端按 (timestamp, ssrc) 去重，
//! 视频与音频时间戳连续、切换瞬间请求 IDR 关键帧，保证无明显卡顿或音画中断。

use crate::dtls::MediaError;

pub const DEFAULT_OVERLAP_MS: u64 = 200;
pub const FALLBACK_OVERLAP_MS: u64 = 100;
pub const CHANNEL_SWITCH_COOLDOWN_MS: u64 = 8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchState {
    /// 单主通道运行，备用通道已预热待命
    Primary,
    /// 双发窗口：主备同时发送视频与音频
    DualSend,
    /// 切换完成后的冷却期，防止链路抖动引发连续切换
    Cooldown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchAction {
    None,
    /// 仅向当前主通道发送
    SendPrimary { index: usize },
    /// 主备双发（接收端去重），同时携带 IDR 关键帧请求
    SendBoth { primary: usize, standby: usize, keyframe: bool },
    /// 关闭旧通道（切换完成后）
    CloseOld { index: usize },
}

#[derive(Debug)]
pub struct ChannelSwitcher {
    active: usize,           // 0 或 1
    standby_ready: bool,
    state: SwitchState,
    epoch: u32,
    overlap_ms: u64,
    switch_started_ms: Option<u64>,
    last_switch_ms: Option<u64>,
    switch_count: u64,
    primary_loss: f64,
    standby_loss: f64,
    primary_bad_since_ms: Option<u64>,
}

impl ChannelSwitcher {
    pub fn new() -> Self {
        Self {
            active: 0, standby_ready: false, state: SwitchState::Primary,
            epoch: 0, overlap_ms: DEFAULT_OVERLAP_MS,
            switch_started_ms: None, last_switch_ms: None, switch_count: 0,
            primary_loss: 0.0, standby_loss: 0.0, primary_bad_since_ms: None,
        }
    }

    pub fn state(&self) -> SwitchState { self.state }
    pub fn active_index(&self) -> usize { self.active }
    pub fn standby_index(&self) -> usize { 1 - self.active }
    pub fn epoch(&self) -> u32 { self.epoch }
    pub fn switch_count(&self) -> u64 { self.switch_count }
    pub fn is_dual_send(&self) -> bool { self.state == SwitchState::DualSend }

    /// 备用通道完成预热（UDP 打通、密钥同步、首帧探测成功）后调用。
    pub fn mark_standby_ready(&mut self) { self.standby_ready = true; }

    /// 上报各通道残余丢包率，供自动切换决策。
    pub fn report_loss(&mut self, active_loss: f64, standby_loss: f64, now_ms: u64) {
        self.primary_loss = active_loss;
        self.standby_loss = standby_loss;
        const BAD_LOSS: f64 = 0.05;
        const GOOD_LOSS: f64 = 0.01;
        const BAD_HOLD_MS: u64 = 2000;
        if active_loss > BAD_LOSS && standby_loss < GOOD_LOSS {
            if self.primary_bad_since_ms.is_none() {
                self.primary_bad_since_ms = Some(now_ms);
            } else if now_ms - self.primary_bad_since_ms.unwrap_or(now_ms) >= BAD_HOLD_MS {
                self.primary_bad_since_ms = None;
                let _ = self.start_switch(now_ms, DEFAULT_OVERLAP_MS);
            }
        } else {
            self.primary_bad_since_ms = None;
        }
    }

    /// 主动发起平滑切换（例如检测到主通道持续弱网或链路变更）。
    pub fn start_switch(&mut self, now_ms: u64, overlap_ms: u64) -> Result<(), MediaError> {
        if !self.standby_ready {
            return Err(MediaError::Malformed("备用通道尚未预热，禁止切换".into()));
        }
        if self.state == SwitchState::DualSend { return Ok(()); }
        if let Some(last) = self.last_switch_ms {
            if now_ms.saturating_sub(last) < CHANNEL_SWITCH_COOLDOWN_MS {
                return Err(MediaError::Replay("切换冷却期内，忽略重复切换".into()));
            }
        }
        self.state = SwitchState::DualSend;
        self.overlap_ms = overlap_ms.max(FALLBACK_OVERLAP_MS);
        self.switch_started_ms = Some(now_ms);
        Ok(())
    }

    /// 每个发送周期调用，返回本周期应执行的通道动作。
    pub fn tick(&mut self, now_ms: u64) -> SwitchAction {
        match self.state {
            SwitchState::Primary => SwitchAction::SendPrimary { index: self.active },
            SwitchState::DualSend => {
                let start = self.switch_started_ms.unwrap_or(now_ms);
                let old = self.active;
                if now_ms.saturating_sub(start) >= self.overlap_ms {
                    self.active = 1 - self.active;
                    self.state = SwitchState::Cooldown;
                    self.switch_started_ms = None;
                    self.last_switch_ms = Some(now_ms);
                    self.epoch = self.epoch.wrapping_add(1);
                    self.switch_count += 1;
                    // 切回单发到新主通道，并关闭旧通道
                    return SwitchAction::CloseOld { index: old };
                }
                SwitchAction::SendBoth { primary: old, standby: 1 - old, keyframe: true }
            }
            SwitchState::Cooldown => {
                if let Some(last) = self.last_switch_ms {
                    if now_ms.saturating_sub(last) >= CHANNEL_SWITCH_COOLDOWN_MS {
                        self.state = SwitchState::Primary;
                    }
                }
                SwitchAction::SendPrimary { index: self.active }
            }
        }
    }

    /// 接收端按 (timestamp, ssrc) 去重：双发窗口内同一帧只渲染一次。
    pub fn should_render(key: (u32, u32), seen: &mut Vec<(u32, u32)>) -> bool {
        if seen.contains(&key) { return false; }
        seen.push(key);
        if seen.len() > 256 { seen.remove(0); }
        true
    }
}

impl Default for ChannelSwitcher {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_before_break_dual_send_then_cutover() {
        let mut s = ChannelSwitcher::new();
        assert_eq!(s.tick(0), SwitchAction::SendPrimary { index: 0 });
        assert!(s.start_switch(1000, 200).is_err(), "未预热不得切换");
        s.mark_standby_ready();
        assert!(s.start_switch(1000, 200).is_ok());
        assert_eq!(s.tick(1050), SwitchAction::SendBoth { primary: 0, standby: 1, keyframe: true });
        assert_eq!(s.tick(1200), SwitchAction::CloseOld { index: 0 });
        assert_eq!(s.active_index(), 1);
        assert_eq!(s.epoch(), 1);
        assert_eq!(s.switch_count(), 1);
        assert!(s.start_switch(1300, 200).is_err(), "冷却期禁止连续切换");
        assert_eq!(s.tick(1300), SwitchAction::SendPrimary { index: 1 });
    }

    #[test]
    fn dedup_prevents_double_render() {
        let mut seen = Vec::new();
        assert!(ChannelSwitcher::should_render((90000, 0x4C414E4C), &mut seen));
        assert!(!ChannelSwitcher::should_render((90000, 0x4C414E4C), &mut seen));
        assert!(ChannelSwitcher::should_render((93000, 0x4C414E4C), &mut seen));
    }
}
