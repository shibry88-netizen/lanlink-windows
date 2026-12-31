//! LanLink 双端共享纯逻辑（Rust 侧）。
//! 与 Android `WireCodec.kt` 保持帧格式、字段名与默认档位字节级一致。

pub mod json;

use json::JsonValue;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const OWNER_FORMAT: &str = "dyn.com.lanlink.owner";
pub const CLIPBOARD_POLL_INTERVAL_MS: u64 = 333;
pub const DEFAULT_PORT: u16 = 47830;

// mDNS TXT 记录键名（与 Android NsdDiscovery 一致）
pub const TXT_VERSION: &str = "v";
pub const TXT_DEVICE_ID: &str = "id";
pub const TXT_NAME: &str = "nm";
pub const TXT_OS: &str = "os";
pub const TXT_CAPS: &str = "cap";
pub const TXT_FINGERPRINT: &str = "fp";
pub const TXT_TTL: &str = "ttl";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    FrameTooLarge(usize),
    InvalidEnvelope(String),
    Json(json::JsonError),
    InvalidState(String),
    Config(String),
    Io(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::FrameTooLarge(n) => write!(f, "帧体 {} 字节超过上限 {}", n, MAX_FRAME_BYTES),
            CoreError::InvalidEnvelope(m) => write!(f, "非法信封: {}", m),
            CoreError::Json(e) => write!(f, "{}", e),
            CoreError::InvalidState(m) => write!(f, "非法状态转换: {}", m),
            CoreError::Config(m) => write!(f, "配置错误: {}", m),
            CoreError::Io(m) => write!(f, "IO 错误: {}", m),
        }
    }
}

impl std::error::Error for CoreError {}

impl From<json::JsonError> for CoreError {
    fn from(e: json::JsonError) -> Self {
        CoreError::Json(e)
    }
}

// ============================================================ 控制信封与帧编解码

#[derive(Debug, Clone, PartialEq)]
pub struct Envelope {
    pub v: u32,
    pub kind: String,
    pub seq: u64,
    pub ts_us: u64,
    pub payload: JsonValue,
}

impl Envelope {
    pub fn new(kind: &str, seq: u64, ts_us: u64, payload: JsonValue) -> Self {
        Self { v: PROTOCOL_VERSION, kind: kind.to_string(), seq, ts_us, payload }
    }

    pub fn to_json(&self) -> String {
        let mut obj = JsonValue::obj();
        // 固定键顺序：v, kind, seq, ts_us, payload（JSON 对象序列化按 BTreeMap 键序）
        let _ = obj.insert("v", JsonValue::Num(self.v as f64));
        let _ = obj.insert("kind", JsonValue::Str(self.kind.clone()));
        let _ = obj.insert("seq", JsonValue::Num(self.seq as f64));
        let _ = obj.insert("ts_us", JsonValue::Num(self.ts_us as f64));
        let _ = obj.insert("payload", self.payload.clone());
        obj.to_json()
    }

    pub fn from_json(text: &str) -> Result<Self, CoreError> {
        let value = JsonValue::parse(text)?;
        let v = value.get("v").and_then(JsonValue::as_u64)
            .ok_or_else(|| CoreError::InvalidEnvelope("缺少 v".into()))? as u32;
        if v != PROTOCOL_VERSION {
            return Err(CoreError::InvalidEnvelope(format!("不支持的协议版本 {}", v)));
        }
        let kind = value.get("kind").and_then(JsonValue::as_str)
            .ok_or_else(|| CoreError::InvalidEnvelope("缺少 kind".into()))?.to_string();
        let seq = value.get("seq").and_then(JsonValue::as_u64)
            .ok_or_else(|| CoreError::InvalidEnvelope("缺少 seq".into()))?;
        let ts_us = value.get("ts_us").and_then(JsonValue::as_u64)
            .ok_or_else(|| CoreError::InvalidEnvelope("缺少 ts_us".into()))?;
        let payload = value.get("payload").cloned().unwrap_or(JsonValue::Null);
        Ok(Self { v, kind, seq, ts_us, payload })
    }
}

/// 4 字节大端长度前缀 + UTF-8 JSON 控制信封，与 Kotlin WireCodec 完全一致。
pub struct FrameCodec;

impl FrameCodec {
    pub fn encode(envelope: &Envelope) -> Result<Vec<u8>, CoreError> {
        let body = envelope.to_json().into_bytes();
        if body.len() > MAX_FRAME_BYTES {
            return Err(CoreError::FrameTooLarge(body.len()));
        }
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// 返回 Ok(Some((信封, 已消费字节数)))；缓冲不足时返回 Ok(None)。
    pub fn decode_one(buf: &[u8]) -> Result<Option<(Envelope, usize)>, CoreError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(CoreError::FrameTooLarge(len));
        }
        if buf.len() < 4 + len {
            return Ok(None);
        }
        let text = std::str::from_utf8(&buf[4..4 + len])
            .map_err(|_| CoreError::InvalidEnvelope("非 UTF-8 帧体".into()))?;
        let envelope = Envelope::from_json(text)?;
        Ok(Some((envelope, 4 + len)))
    }
}

// ============================================================ 设备信息与 TXT 记录

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub caps: Vec<String>,
    pub fingerprint: String,
    pub host: String,
    pub port: u16,
    pub ips: Vec<String>,
    pub ttl: u64,
}

impl DeviceInfo {
    pub fn txt_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert(TXT_VERSION.to_string(), PROTOCOL_VERSION.to_string());
        map.insert(TXT_DEVICE_ID.to_string(), self.device_id.clone());
        map.insert(TXT_NAME.to_string(), self.name.clone());
        map.insert(TXT_OS.to_string(), self.os.clone());
        map.insert(TXT_CAPS.to_string(), self.caps.join(","));
        map.insert(TXT_FINGERPRINT.to_string(), self.fingerprint.clone());
        map.insert(TXT_TTL.to_string(), self.ttl.to_string());
        map
    }

    pub fn from_txt(txt: &BTreeMap<String, String>, host: &str, port: u16) -> Option<Self> {
        let device_id = txt.get(TXT_DEVICE_ID)?.clone();
        let ttl = txt.get(TXT_TTL).and_then(|v| v.parse().ok()).unwrap_or(60);
        Some(Self {
            device_id,
            name: txt.get(TXT_NAME).cloned().unwrap_or_else(|| "未知设备".into()),
            os: txt.get(TXT_OS).cloned().unwrap_or_else(|| "unknown".into()),
            caps: txt.get(TXT_CAPS)
                .map(|s| s.split(',').filter(|x| !x.is_empty()).map(|x| x.to_string()).collect())
                .unwrap_or_default(),
            fingerprint: txt.get(TXT_FINGERPRINT).cloned().unwrap_or_default(),
            host: host.to_string(),
            port,
            ips: Vec::new(),
            ttl,
        })
    }
}

// ============================================================ 会话状态机

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Discovered,
    Pairing,
    Active,
    Paused,
    Disconnected,
}

impl SessionState {
    pub fn transition(self, event: &str) -> Result<Self, CoreError> {
        match (self, event) {
            (SessionState::Discovered, "connect") => Ok(SessionState::Pairing),
            (SessionState::Pairing, "pin_ok") => Ok(SessionState::Active),
            (SessionState::Pairing, "failed" | "disconnect") => Ok(SessionState::Disconnected),
            (SessionState::Active, "pause") => Ok(SessionState::Paused),
            (SessionState::Active, "disconnect") => Ok(SessionState::Disconnected),
            (SessionState::Paused, "resume") => Ok(SessionState::Active),
            (SessionState::Paused, "disconnect") => Ok(SessionState::Disconnected),
            (SessionState::Disconnected, "rediscover") => Ok(SessionState::Discovered),
            _ => Err(CoreError::InvalidState(format!("{:?} 不接受事件 {}", self, event))),
        }
    }
}

// ============================================================ 自适应档位

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoTier {
    pub level: u32,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub min_bps: u64,
    pub max_bps: u64,
}

pub const TIERS: [VideoTier; 5] = [
    VideoTier { level: 0, width: 960, height: 540, fps: 18, min_bps: 1_000_000, max_bps: 2_000_000 },
    VideoTier { level: 1, width: 1280, height: 720, fps: 30, min_bps: 3_000_000, max_bps: 5_000_000 },
    VideoTier { level: 2, width: 1920, height: 1080, fps: 30, min_bps: 6_000_000, max_bps: 10_000_000 },
    VideoTier { level: 3, width: 1920, height: 1080, fps: 60, min_bps: 12_000_000, max_bps: 20_000_000 },
    VideoTier { level: 4, width: 2560, height: 1440, fps: 60, min_bps: 25_000_000, max_bps: 40_000_000 },
];

#[derive(Debug, Clone, Copy)]
pub struct Telemetry {
    pub bwe_bps: u64,
    pub loss_ratio: f64,
    pub encode_ms: f64,
    pub freeze_count: u32,
    pub frame_is_static: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub tier: VideoTier,
    pub target_bps: u64,
    pub send_fps: u32,
    pub frame_divisor: u32,
    pub changed: bool,
}

pub struct AdaptiveController {
    pub level: u32,
    last_change_ms: i64,
    down_since_ms: Option<i64>,
    up_since_ms: Option<i64>,
    last_freezes: u32,
    upgrade_hold_ms: i64,
    downgrade_hold_ms: i64,
    cooldown_ms: i64,
}

impl AdaptiveController {
    pub fn new(initial_level: u32) -> Self {
        Self {
            level: initial_level.min(4),
            last_change_ms: -1_000_000,
            down_since_ms: None,
            up_since_ms: None,
            last_freezes: 0,
            upgrade_hold_ms: 3000,
            downgrade_hold_ms: 1000,
            cooldown_ms: 3000,
        }
    }

    fn tier(&self) -> VideoTier {
        TIERS[self.level as usize]
    }

    fn decide(&self, t: Telemetry, changed: bool) -> Decision {
        let tier = self.tier();
        let target = if t.bwe_bps > 0 {
            (t.bwe_bps * 85 / 100).clamp(tier.min_bps, tier.max_bps)
        } else {
            (tier.min_bps + tier.max_bps) / 2
        };
        let send_fps = if t.frame_is_static {
            tier.fps.min(5)
        } else {
            tier.fps
        };
        let capture_fps = 60;
        let divisor = ((capture_fps + send_fps / 2) / send_fps.max(1)).max(1);
        Decision {
            tier,
            target_bps: if t.frame_is_static { (target * 40 / 100).max(tier.min_bps * 35 / 100) } else { target },
            send_fps: capture_fps / divisor,
            frame_divisor: divisor,
            changed,
        }
    }

    pub fn update(&mut self, t: Telemetry, now_ms: i64) -> Decision {
        let tier = self.tier();
        let budget_ms = 1000.0 / tier.fps as f64;
        let new_freezes = t.freeze_count.saturating_sub(self.last_freezes);
        self.last_freezes = t.freeze_count;

        let down = |me: &mut Self, reason: &str| -> Decision {
            let changed = me.level > 0;
            if changed { me.level -= 1; me.last_change_ms = now_ms; }
            let _ = reason;
            me.decide(t, changed)
        };
        let up = |me: &mut Self| -> Decision {
            let changed = me.level < 4;
            if changed { me.level += 1; me.last_change_ms = now_ms; }
            me.decide(t, changed)
        };

        if new_freezes >= 2 || t.loss_ratio > 0.05 || t.encode_ms > budget_ms * 1.5 {
            return down(self, "urgent");
        }
        if t.bwe_bps < tier.min_bps * 75 / 100 {
            if self.down_since_ms.is_none() {
                self.down_since_ms = Some(now_ms);
            } else if now_ms - self.down_since_ms.unwrap_or(now_ms) >= self.downgrade_hold_ms {
                self.down_since_ms = None;
                return down(self, "bwe");
            }
        } else {
            self.down_since_ms = None;
        }
        let next = if self.level < 4 { Some(TIERS[(self.level + 1) as usize]) } else { None };
        if let Some(n) = next {
            if t.loss_ratio < 0.01 && t.encode_ms < budget_ms * 0.8
                && t.bwe_bps > (n.max_bps as f64 * 1.3) as u64
            {
                if self.up_since_ms.is_none() { self.up_since_ms = Some(now_ms); }
                if now_ms - self.up_since_ms.unwrap_or(now_ms) >= self.upgrade_hold_ms
                    && now_ms - self.last_change_ms >= self.cooldown_ms
                {
                    self.up_since_ms = None;
                    return up(self);
                }
            } else {
                self.up_since_ms = None;
            }
        }
        self.decide(t, false)
    }
}

// ============================================================ 剪贴板防回环

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardOwner {
    pub session_id: String,
    pub device_id: String,
    pub content_hash: String,
}

impl ClipboardOwner {
    pub fn new(session_id: &str, device_id: &str, content_hash: &str) -> Self {
        Self {
            session_id: session_id.to_string(),
            device_id: device_id.to_string(),
            content_hash: content_hash.to_string(),
        }
    }

    pub fn is_own(&self, session_id: &str, device_id: &str) -> bool {
        self.session_id == session_id && self.device_id == device_id
    }

    pub fn to_json(&self) -> JsonValue {
        let mut obj = JsonValue::obj();
        let _ = obj.insert("session_id", JsonValue::Str(self.session_id.clone()));
        let _ = obj.insert("device_id", JsonValue::Str(self.device_id.clone()));
        let _ = obj.insert("content_hash", JsonValue::Str(self.content_hash.clone()));
        obj
    }
}

// ============================================================ 默认配置（与 installer/defaults.toml 一致）

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub device_name: String,
    pub port: u16,
    pub mdns_enabled: bool,
    pub lan_only: bool,
    pub auto_start_agent: bool,
    pub start_with_windows: bool,
    pub clipboard_read: bool,
    pub clipboard_auto_sync: bool,
    pub input_enabled: bool,
    pub minimize_to_tray: bool,
    pub log_level: String,
}

impl Config {
    pub fn defaults() -> Self {
        let device_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "Windows-PC".to_string());
        Self {
            device_name,
            port: DEFAULT_PORT,
            mdns_enabled: true,
            lan_only: true,
            auto_start_agent: true,
            start_with_windows: false,
            clipboard_read: true,
            clipboard_auto_sync: false,
            input_enabled: true,
            minimize_to_tray: true,
            log_level: "warn".to_string(),
        }
    }

    pub fn render_toml(&self) -> String {
        format!(
            "device_name = \"{name}\"\nport = {port}\nmdns_enabled = {mdns}\nlan_only = {lan}\n\
             auto_start_agent = {agent}\nstart_with_windows = {startup}\nclipboard_read = {cread}\n\
             clipboard_auto_sync = {csync}\ninput_enabled = {input}\nminimize_to_tray = {tray}\n\
             log_level = \"{level}\"\n",
            name = self.device_name.replace('"', "\\\""),
            port = self.port,
            mdns = self.mdns_enabled,
            lan = self.lan_only,
            agent = self.auto_start_agent,
            startup = self.start_with_windows,
            cread = self.clipboard_read,
            csync = self.clipboard_auto_sync,
            input = self.input_enabled,
            tray = self.minimize_to_tray,
            level = self.log_level,
        )
    }

    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let content = fs::read_to_string(path)
            .map_err(|e| CoreError::Io(format!("读取 {:?} 失败: {}", path, e)))?;
        let mut cfg = Self::defaults();
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, val) = line.split_once('=')
                .ok_or_else(|| CoreError::Config(format!("无法解析行: {}", line)))?;
            let key = key.trim();
            let val = val.trim();
            match key {
                "device_name" => cfg.device_name = val.trim_matches('"').to_string(),
                "port" => cfg.port = val.parse().map_err(|_| CoreError::Config("port 非法".into()))?,
                "log_level" => cfg.log_level = val.trim_matches('"').to_string(),
                "mdns_enabled" => cfg.mdns_enabled = parse_bool(val, key)?,
                "lan_only" => cfg.lan_only = parse_bool(val, key)?,
                "auto_start_agent" => cfg.auto_start_agent = parse_bool(val, key)?,
                "start_with_windows" => cfg.start_with_windows = parse_bool(val, key)?,
                "clipboard_read" => cfg.clipboard_read = parse_bool(val, key)?,
                "clipboard_auto_sync" => cfg.clipboard_auto_sync = parse_bool(val, key)?,
                "input_enabled" => cfg.input_enabled = parse_bool(val, key)?,
                "minimize_to_tray" => cfg.minimize_to_tray = parse_bool(val, key)?,
                _ => {} // 忽略未知键，保证向后兼容
            }
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CoreError::Io(format!("创建 {:?} 失败: {}", parent, e)))?;
        }
        fs::write(path, self.render_toml())
            .map_err(|e| CoreError::Io(format!("写入 {:?} 失败: {}", path, e)))
    }
}

fn parse_bool(val: &str, key: &str) -> Result<bool, CoreError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CoreError::Config(format!("{} 必须为 true 或 false", key))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let mut payload = JsonValue::obj();
        payload.insert("device", JsonValue::Str("Office-PC".into())).unwrap();
        payload.insert("pin", JsonValue::Str("7392".into())).unwrap();
        let env = Envelope::new("connect", 7, 1_700_000_000_000_000, payload);
        let bytes = FrameCodec::encode(&env).unwrap();
        assert_eq!(&bytes[0..4], &((bytes.len() - 4) as u32).to_be_bytes());
        let (decoded, consumed) = FrameCodec::decode_one(&bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded, env);
        // 半包返回 None
        assert!(FrameCodec::decode_one(&bytes[..bytes.len() - 1]).unwrap().is_none());
    }

    #[test]
    fn device_txt_roundtrip() {
        let mut txt = BTreeMap::new();
        txt.insert(TXT_DEVICE_ID.into(), "9f2a".into());
        txt.insert(TXT_NAME.into(), "Office-PC".into());
        txt.insert(TXT_OS.into(), "win/10.0".into());
        txt.insert(TXT_CAPS.into(), "agent,ctrl,clip".into());
        txt.insert(TXT_TTL.into(), "60".into());
        txt.insert(TXT_VERSION.into(), PROTOCOL_VERSION.to_string());
        txt.insert(TXT_FINGERPRINT.into(), "ab12cd34".into());
        let dev = DeviceInfo::from_txt(&txt, "office.local", DEFAULT_PORT).unwrap();
        assert_eq!(dev.fingerprint, "ab12cd34");
        assert_eq!(dev.txt_map(), txt);
        assert_eq!(dev.caps.len(), 3);
    }

    #[test]
    fn state_machine() {
        let s = SessionState::Discovered.transition("connect").unwrap();
        assert_eq!(s, SessionState::Pairing);
        assert_eq!(s.transition("pin_ok").unwrap(), SessionState::Active);
        assert!(SessionState::Discovered.transition("pin_ok").is_err());
    }

    #[test]
    fn adaptation_prefers_resolution_then_raises_fps() {
        let mut c = AdaptiveController::new(3);
        // 带宽不足：先降到 L2 (1080p30) 保分辨率
        c.update(Telemetry { bwe_bps: 8_000_000, loss_ratio: 0.0, encode_ms: 8.0, freeze_count: 0, frame_is_static: false }, 1000);
        let d = c.update(Telemetry { bwe_bps: 8_000_000, loss_ratio: 0.0, encode_ms: 8.0, freeze_count: 0, frame_is_static: false }, 2000);
        assert!(d.changed && d.tier.level == 2 && d.tier.width == 1920 && d.send_fps == 30);
        // 静止文字：5fps 保清晰
        let s = c.update(Telemetry { bwe_bps: 8_000_000, loss_ratio: 0.0, encode_ms: 8.0, freeze_count: 0, frame_is_static: true }, 3000);
        assert_eq!(s.send_fps, 5);
    }

    #[test]
    fn clipboard_owner_roundtrip() {
        let owner = ClipboardOwner::new("s1", "dev-A", "abcd");
        assert!(owner.is_own("s1", "dev-A"));
        assert!(!owner.is_own("s1", "dev-B"));
        assert_eq!(owner.to_json().get("session_id").and_then(JsonValue::as_str), Some("s1"));
    }

    #[test]
    fn config_defaults_and_roundtrip() {
        let cfg = Config::defaults();
        assert!(cfg.lan_only && !cfg.clipboard_auto_sync && !cfg.start_with_windows);
        let text = cfg.render_toml();
        assert!(text.contains("clipboard_auto_sync = false"));
        let path = std::env::temp_dir().join("lanlink_core_config_test.toml");
        cfg.save(&path).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded, cfg);
        let _ = fs::remove_file(&path);
    }
}
