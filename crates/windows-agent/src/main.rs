//! LanLink Windows 被控端入口。
//! 安装程序默认以当前用户运行本程序，自动广播 mDNS、监听控制握手并显示配对 PIN。

use lanlink_core::{json::JsonValue, Config, CoreError, Envelope, FrameCodec, TIERS};
use lanlink_discovery::{make_device, MdnsDaemon};
use lanlink_media::{
    crypto::{hkdf_sha256, x25519},
    health::{HealthAction, HealthMetrics, NetworkHealthMonitor},
    now_ms,
    rtp::DEFAULT_MTU,
    rtx::MediaFeedback,
    switch::{ChannelSwitcher, SwitchAction},
    MediaChannel, MediaSession,
};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const APP_NAME: &str = "LanLink";
const SERVICE_NAME: &str = "LanLinkAgent";

struct Args {
    port: Option<u16>,
    name: Option<String>,
    config: Option<PathBuf>,
    verbose: bool,
    install_service: bool,
    uninstall_service: bool,
    stream_file: Option<PathBuf>,
    prefer_level: Option<u32>,
    version: bool,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        port: None,
        name: None,
        config: None,
        verbose: false,
        install_service: false,
        uninstall_service: false,
        stream_file: None,
        prefer_level: None,
        version: false,
        help: false,
    };
    let mut iter = env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--port" => args.port = Some(iter.next().ok_or("--port 缺少值")?.parse()
                .map_err(|_| "--port 必须为 1-65535 的整数")?),
            "--name" => args.name = Some(iter.next().ok_or("--name 缺少值")?),
            "--config" => args.config = Some(PathBuf::from(iter.next().ok_or("--config 缺少值")?)),
            "--verbose" => args.verbose = true,
            "--install-service" => args.install_service = true,
            "--uninstall-service" => args.uninstall_service = true,
            "--stream-file" => args.stream_file = Some(PathBuf::from(iter.next().ok_or("--stream-file 缺少值")?)),
            "--prefer-level" => args.prefer_level = Some(iter.next().ok_or("--prefer-level 缺少值")?.parse()
                .map_err(|_| "--prefer-level 必须为 0-4")?),
            "--version" | "-V" => args.version = true,
            "--help" | "-h" => args.help = true,
            other => return Err(format!("未知参数: {}", other)),
        }
    }
    Ok(args)
}

fn print_help() {
    println!("LanLink Windows Agent v{}", env!("CARGO_PKG_VERSION"));
    println!("用法: lanlink-agent [选项]");
    println!("  --port <PORT>       覆盖监听端口（默认 47830）");
    println!("  --name <NAME>       覆盖设备显示名（默认计算机名）");
    println!("  --config <PATH>     指定配置文件路径");
    println!("  --verbose           输出调试日志");
    println!("  --install-service   注册开机自启（需管理员权限）");
    println!("  --uninstall-service 卸载开机自启（需管理员权限）");
    println!("  --stream-file <PATH> 推送指定 H.264 Annex-B 文件用于媒体通道验证");
    println!("  --prefer-level <0-4> 用户原设置档位（默认 3 = 1080p60，降级后需用户确认才恢复）");
    println!("  --version           显示版本");
    println!("  --help              显示帮助");
}

fn default_config_path() -> PathBuf {
    let appdata = env::var("APPDATA")
        .or_else(|_| env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(appdata).join(APP_NAME).join("config.toml")
}

fn load_config(args: &Args) -> Result<Config, CoreError> {
    let path = args.config.clone().unwrap_or_else(default_config_path);
    if path.exists() {
        let mut cfg = Config::load(&path)?;
        // 安装程序写入的占位名称替换为真实计算机名，并回写一次
        if cfg.device_name == "Windows-PC" {
            cfg.device_name = Config::defaults().device_name;
            cfg.save(&path)?;
        }
        Ok(cfg)
    } else {
        let cfg = Config::defaults();
        cfg.save(&path)?;
        Ok(cfg)
    }
}

/// 使用操作系统 CSPRNG 生成 6 位配对 PIN（Windows: BCryptGenRandom）。
fn generate_pin() -> String {
    let mut bytes = [0u8; 4];
    fill_random(&mut bytes);
    let n = u32::from_le_bytes(bytes) % 1_000_000;
    format!("{:06}", n)
}

#[cfg(windows)]
fn fill_random(buf: &mut [u8]) {
    use std::ffi::c_void;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            p_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if status != 0 {
        // CSPRNG 失败时绝不退化到弱随机，直接终止进程
        eprintln!("无法获取安全随机数 (BCryptGenRandom 返回 {})", status);
        std::process::exit(2);
    }
}

#[cfg(not(windows))]
fn fill_random(buf: &mut [u8]) {
    // 仅用于非 Windows 目标上的协议自测；Windows 生产构建使用 BCryptGenRandom
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
}

fn now_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_micros() as u64
}

fn service_install() -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\"", exe.display());
    let status = Command::new("sc.exe")
        .args(["create", SERVICE_NAME, "binPath=", &bin_path, "start=", "auto",
               "DisplayName=", "\"LanLink Agent\""])
        .status()
        .map_err(|e| format!("调用 sc.exe 失败: {}", e))?;
    if status.success() {
        println!("已注册开机自启服务 {}（需管理员权限运行）", SERVICE_NAME);
        Ok(())
    } else {
        Err(format!("注册服务失败 (退出码 {:?})，请以管理员身份运行", status.code()))
    }
}

fn service_uninstall() -> Result<(), String> {
    let status = Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .status()
        .map_err(|e| format!("调用 sc.exe 失败: {}", e))?;
    if status.success() {
        println!("已卸载开机自启服务 {}", SERVICE_NAME);
        Ok(())
    } else {
        Err(format!("卸载服务失败 (退出码 {:?})", status.code()))
    }
}

fn json_bytes(bytes: &[u8]) -> JsonValue {
    JsonValue::Arr(bytes.iter().map(|b| JsonValue::Num(*b as f64)).collect())
}

fn read_json_bytes(value: &JsonValue, key: &str) -> Option<Vec<u8>> {
    match value.get(key)? {
        JsonValue::Arr(items) => items.iter()
            .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect(),
        _ => None,
    }
}

fn io_invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

fn send_control(stream: &mut TcpStream, seq: &mut u64, kind: &str, payload: JsonValue) -> std::io::Result<()> {
    *seq += 1;
    let env = Envelope::new(kind, *seq, now_us(), payload);
    let bytes = FrameCodec::encode(&env).map_err(|e| io_invalid(&e.to_string()))?;
    stream.write_all(&bytes)?;
    stream.flush()
}

/// 统一会话循环：控制信令、RTX/NACK、主备通道热切换、弱网自适应与恢复确认。
fn run_session(
    mut stream: TcpStream,
    mut primary: MediaChannel,
    mut standby: MediaChannel,
    mut switcher: ChannelSwitcher,
    mut health: NetworkHealthMonitor,
    stream_file: Option<PathBuf>,
    verbose: bool,
) {
    let _ = stream.set_nonblocking(true);
    let stream_data = stream_file.as_ref().and_then(|p| match fs::read(p) {
        Ok(d) => { println!("[媒体] 开始推送 H.264 流: {} ({} 字节)", p.display(), d.len()); Some(d) }
        Err(e) => { eprintln!("[媒体] 无法读取流文件 {:?}: {}", p, e); None }
    });
    let mut ctrl_seq = 100u64;
    let mut tcp_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut video_ts = 0u32;
    let mut audio_ts = 0u32;
    let mut last_video_send_ms = 0u64;
    let mut last_audio_send_ms = 0u64;
    let mut last_fb_ms = 0u64;
    let mut last_health_ms = 0u64;
    let mut rtt_ms = 6u32;
    let mut jitter_ms = 3u32;
    let mut bwe_bps = 20_000_000u64;
    let mut freeze_count = 0u32;
    let mut rendered_fps = 60u32;
    let mut encode_ms = 8.0f64;
    let mut decode_ms = 6u32;
    let mut loss_ratio = 0.0f64;

    loop {
        let now = now_ms();
        // 1) 处理控制信令（NACK 反馈、恢复确认、通道切换请求）
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                tcp_buf.extend_from_slice(&chunk[..n]);
                while let Ok(Some((env, consumed))) = FrameCodec::decode_one(&tcp_buf) {
                    tcp_buf.drain(..consumed);
                    match env.kind.as_str() {
                        "media_feedback" => {
                            if let Some(fb) = MediaFeedback::from_json(&env.payload) {
                                let target = if fb.channel_id == standby.channel_id() { &mut standby } else { &mut primary };
                                let _ = target.handle_feedback(&fb);
                                rtt_ms = fb.rtt_ms;
                                jitter_ms = fb.jitter_ms;
                                loss_ratio = fb.loss_ratio;
                                bwe_bps = fb.bwe_bps;
                                freeze_count = fb.freeze_count;
                                rendered_fps = fb.rendered_fps;
                                decode_ms = fb.decode_ms;
                            }
                        }
                        "recovery_decision" => {
                            let pid = env.payload.get("prompt_id").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
                            let accept = env.payload.get("accept").and_then(JsonValue::as_bool).unwrap_or(false);
                            match health.on_user_decision(pid, accept) {
                                HealthAction::Restore { from, to } => {
                                    health.complete_restore();
                                    primary.request_keyframe();
                                    standby.request_keyframe();
                                    println!("[恢复] 用户确认：由 L{} 恢复至用户原设置 L{}", from, to);
                                    let mut p = JsonValue::obj();
                                    let _ = p.insert("width", JsonValue::Num(TIERS[to as usize].width as f64));
                                    let _ = p.insert("height", JsonValue::Num(TIERS[to as usize].height as f64));
                                    let _ = p.insert("fps", JsonValue::Num(TIERS[to as usize].fps as f64));
                                    let _ = send_control(&mut stream, &mut ctrl_seq, "video_config", p);
                                }
                                _ => println!("[恢复] 用户选择保持当前档位 L{}", health.active_level),
                            }
                        }
                        "channel_switch_req" => {
                            if switcher.start_switch(now, 200).is_ok() {
                                println!("[通道] 收到主动切换请求，进入双发窗口");
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }

        // 2) 按通道切换策略发送视频与音频（同一 RTP 时间戳，双发窗口接收端去重）
        let action = switcher.tick(now);
        let tier = TIERS[health.active_level as usize];
        let frame_interval_ms = 1000 / tier.fps.max(1);
        if let Some(data) = &stream_data {
            if now.saturating_sub(last_video_send_ms) >= frame_interval_ms as u64 {
                last_video_send_ms = now;
                let targets: Vec<&mut MediaChannel> = match action {
                    SwitchAction::SendBoth { primary: p, standby: s, .. } => {
                        if p == 0 { vec![&mut primary, &mut standby] } else { vec![&mut standby, &mut primary] }
                    }
                    SwitchAction::SendPrimary { index } => {
                        if index == 0 { vec![&mut primary] } else { vec![&mut standby] }
                    }
                    SwitchAction::CloseOld { index } => {
                        let active = 1 - index; // tick 已完成切换，向新主通道发送
                        if active == 0 { vec![&mut primary] } else { vec![&mut standby] }
                    }
                    SwitchAction::None => Vec::new(),
                };
                for ch in targets {
                    if let Err(e) = ch.send_frame(data, video_ts) {
                        if verbose { eprintln!("[媒体] 发送失败: {}", e); }
                    }
                }
                video_ts = video_ts.wrapping_add((90_000 / tier.fps.max(1)) as u32);
            }
            if now.saturating_sub(last_audio_send_ms) >= 20 {
                last_audio_send_ms = now;
                let silent_opus = [0xF8u8, 0xFF, 0xFE]; // Opus Comfort Noise / 静音帧
                match action {
                    SwitchAction::SendBoth { .. } => {
                        let _ = primary.send_audio_frame(&silent_opus, audio_ts);
                        let _ = standby.send_audio_frame(&silent_opus, audio_ts);
                    }
                    SwitchAction::SendPrimary { index } => {
                        let ch = if index == 0 { &mut primary } else { &mut standby };
                        let _ = ch.send_audio_frame(&silent_opus, audio_ts);
                    }
                    SwitchAction::CloseOld { index } => {
                        let ch = if index == 0 { &mut standby } else { &mut primary };
                        let _ = ch.send_audio_frame(&silent_opus, audio_ts);
                    }
                    SwitchAction::None => {}
                }
                audio_ts = audio_ts.wrapping_add(960); // 20ms @ 48kHz
            }
        } else {
            if let Ok(Some(frame)) = primary.recv_frame() {
                if verbose { println!("[媒体] 收到帧 {} 字节", frame.len()); }
            }
            if switcher.is_dual_send() {
                if let Ok(Some(_)) = standby.recv_frame() {}
            }
        }

        // 3) 周期发送 RTX/NACK 与弱网观测反馈
        if now.saturating_sub(last_fb_ms) >= 100 {
            last_fb_ms = now;
            let mut fb = primary.poll_video_feedback(rtt_ms, jitter_ms, rendered_fps, decode_ms);
            fb.loss_ratio = loss_ratio;
            fb.bwe_bps = bwe_bps;
            fb.freeze_count = freeze_count;
            fb.channel_id = primary.channel_id();
            let _ = send_control(&mut stream, &mut ctrl_seq, "media_feedback", fb.to_json());
            let afb = primary.poll_audio_feedback();
            if !afb.nack_seqs.is_empty() {
                let _ = send_control(&mut stream, &mut ctrl_seq, "media_feedback", afb.to_json());
            }
        }

        // 4) 每秒执行弱网判定与恢复确认门控
        if now.saturating_sub(last_health_ms) >= 1000 {
            last_health_ms = now;
            let metrics = HealthMetrics {
                bwe_bps, loss_ratio, rtt_ms, jitter_ms, encode_ms,
                freeze_count, rendered_fps, decode_ms,
            };
            match health.update(&metrics, now) {
                HealthAction::Downgrade { from, to, reason } => {
                    println!("[弱网] 自动降级 L{} -> L{}（{}），用户原设置 L{} 保持不变",
                        from, to, reason, health.preferred_level);
                    primary.request_keyframe();
                    standby.request_keyframe();
                    let mut p = JsonValue::obj();
                    let _ = p.insert("width", JsonValue::Num(TIERS[to as usize].width as f64));
                    let _ = p.insert("height", JsonValue::Num(TIERS[to as usize].height as f64));
                    let _ = p.insert("fps", JsonValue::Num(TIERS[to as usize].fps as f64));
                    let _ = send_control(&mut stream, &mut ctrl_seq, "video_config", p);
                }
                HealthAction::EmitRecoveryPrompt(p) => {
                    println!("[恢复] 网络已稳定 {}s，向控制端发送确认弹窗 prompt_id={}",
                        p.stable_seconds, p.prompt_id);
                    let mut payload = JsonValue::obj();
                    let _ = payload.insert("prompt_id", JsonValue::Num(p.prompt_id as f64));
                    let _ = payload.insert("preferred_level", JsonValue::Num(p.preferred_level as f64));
                    let _ = payload.insert("active_level", JsonValue::Num(p.active_level as f64));
                    let _ = payload.insert("stable_seconds", JsonValue::Num(p.stable_seconds as f64));
                    let _ = payload.insert("bwe_bps", JsonValue::Num(p.bwe_bps as f64));
                    let _ = payload.insert("loss_ratio", JsonValue::Num(p.loss_ratio));
                    let _ = payload.insert("rtt_ms", JsonValue::Num(p.rtt_ms as f64));
                    let _ = send_control(&mut stream, &mut ctrl_seq, "recovery_prompt", payload);
                }
                HealthAction::SuggestChannelSwitch => {
                    if switcher.start_switch(now, 200).is_ok() {
                        println!("[通道] 主通道持续弱网，启动主备热切换（双发 200ms）");
                    }
                }
                HealthAction::Restore { .. } => {}
                HealthAction::None => {}
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// 处理控制握手：PIN 校验 + X25519 密钥交换 + SAS 派生，成功后进入 DTLS/SRTP 媒体循环。
fn handle_connection(mut stream: TcpStream, peer: SocketAddr, pin: &str, cfg: &Config,
                     verbose: bool, stream_file: Option<PathBuf>,
                     prefer_level: u32) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let envelope = loop {
        match FrameCodec::decode_one(&buffer) {
            Ok(Some((env, _consumed))) => {
                if verbose { println!("[控制] 收到 {} seq={}", env.kind, env.seq); }
                break env;
            }
            Ok(None) => {
                let n = stream.read(&mut chunk)?;
                if n == 0 { return Ok(()); }
                buffer.extend_from_slice(&chunk[..n]);
                if buffer.len() > lanlink_core::MAX_FRAME_BYTES + 4 {
                    return Err(io_invalid("帧超限"));
                }
            }
            Err(e) => return Err(io_invalid(&e.to_string())),
        }
    };
    if envelope.kind != "hello" {
        return Err(io_invalid("首帧必须为 hello"));
    }

    let pin_ok = envelope.payload.get("pin").and_then(JsonValue::as_str) == Some(pin);
    let peer_pub = read_json_bytes(&envelope.payload, "ephemeral_x25519_pub")
        .ok_or_else(|| io_invalid("缺少 ephemeral_x25519_pub"))?;
    if peer_pub.len() != 32 {
        return Err(io_invalid("X25519 公钥长度必须为 32 字节"));
    }
    let mut peer_pub_arr = [0u8; 32];
    peer_pub_arr.copy_from_slice(&peer_pub);

    let mut agent_priv = [0u8; 32];
    fill_random(&mut agent_priv);
    let mut salt = [0u8; 32];
    fill_random(&mut salt);
    let base = [9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
    let agent_pub = x25519(&agent_priv, &base);
    let shared = x25519(&agent_priv, &peer_pub_arr);
    let sas_bytes = hkdf_sha256(&shared, &salt, b"lanlink-sas-v1", 4);
    let sas = format!("{:04}", ((sas_bytes[0] as u32) << 8 | sas_bytes[1] as u32) % 10_000);
    let peer_media_port = envelope.payload.get("media_port")
        .and_then(JsonValue::as_u64).unwrap_or(47831) as u16;

    let mut payload = JsonValue::obj();
    let _ = payload.insert("device_name", JsonValue::Str(cfg.device_name.clone()));
    let _ = payload.insert("pin_ok", JsonValue::Bool(pin_ok));
    let _ = payload.insert("sas", JsonValue::Str(sas.clone()));
    let _ = payload.insert("ephemeral_x25519_pub", json_bytes(&agent_pub));
    let _ = payload.insert("salt", json_bytes(&salt));
    let _ = payload.insert("media_port", JsonValue::Num((cfg.port + 1) as f64));
    let _ = payload.insert("clipboard_read", JsonValue::Bool(cfg.clipboard_read));
    let _ = payload.insert("clipboard_auto_sync", JsonValue::Bool(cfg.clipboard_auto_sync));
    let _ = payload.insert("input_enabled", JsonValue::Bool(cfg.input_enabled));
    let _ = payload.insert("protocol", JsonValue::Num(lanlink_core::PROTOCOL_VERSION as f64));
    let resp = Envelope::new("hello_resp", envelope.seq + 1, now_us(), payload);
    let bytes = FrameCodec::encode(&resp).map_err(|e| io_invalid(&e.to_string()))?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    if !pin_ok {
        println!("[控制] 拒绝连接：PIN 不匹配");
        return Ok(());
    }

    println!("[控制] PIN 校验通过 · SAS={} · 建立主备 DTLS/SRTP 媒体通道", sas);
    let session_a = MediaSession::new(&shared, &salt, false);
    let session_b = MediaSession::new(&shared, &salt, false);
    let mut primary = MediaChannel::bind(&format!("0.0.0.0:{}", cfg.port + 1), session_a, DEFAULT_MTU, 1)
        .map_err(|e| io_invalid(&e.to_string()))?;
    let mut standby = MediaChannel::bind(&format!("0.0.0.0:{}", cfg.port + 2), session_b, DEFAULT_MTU, 2)
        .map_err(|e| io_invalid(&e.to_string()))?;
    primary.connect(SocketAddr::new(peer.ip(), peer_media_port));
    standby.connect(SocketAddr::new(peer.ip(), peer_media_port.saturating_add(1)));
    // 备用通道预热：发送一个探测帧打通 UDP 路径与防火墙映射
    let _ = standby.send_audio_frame(&[0xF8, 0xFF, 0xFE], 0);
    let mut switcher = ChannelSwitcher::new();
    switcher.mark_standby_ready();
    let health = NetworkHealthMonitor::new(prefer_level);
    println!("[通道] 主备通道就绪（{} / {}），用户原设置 L{}",
        cfg.port + 1, cfg.port + 2, health.preferred_level);
    run_session(stream, primary, standby, switcher, health, stream_file, verbose);
    Ok(())
}

fn run(args: &Args) -> Result<(), String> {
    let cfg = load_config(args).map_err(|e| e.to_string())?;
    let port = args.port.unwrap_or(cfg.port);
    let name = args.name.clone().unwrap_or_else(|| cfg.device_name.clone());
    let pin = generate_pin();
    let device_id = format!("{:016x}", now_us());

    let info = make_device(&name, &device_id, &device_id[..8]);
    let (tx, rx) = mpsc::channel();
    // mDNS 端口被系统 mDNS 服务占用或防火墙拦截时不阻断启动：控制面仍可直连
    let discovery = match MdnsDaemon::start(info, tx) {
        Ok(d) => Some(d),
        Err(e) => {
            eprintln!("[发现] 无法启动 mDNS: {}；本机仍可运行，手机端可通过 IP 直连", e);
            None
        }
    };

    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|e| format!("无法监听端口 {}: {}", port, e))?;
    listener.set_nonblocking(true)
        .map_err(|e| format!("设置非阻塞监听失败: {}", e))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    install_ctrl_handler(shutdown.clone());

    println!("{} 已启动 · 设备名: {} · 局域网端口: {}", APP_NAME, name, port);
    println!("本机局域网地址: {}", lanlink_discovery::detect_local_ipv4());
    println!("配对 PIN: {}  （仅在同一 Wi-Fi 下可见，不经过公网）", pin);
    println!("按 Ctrl+C 退出");

    while !shutdown.load(Ordering::Relaxed) {
        // 处理 mDNS 回调，维持 channel 排空
        while let Ok(dev) = rx.try_recv() {
            if args.verbose {
                println!("[发现] {} ({:?})", dev.name, dev.ips);
            }
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if args.verbose {
                    println!("[连接] 来自 {}", peer);
                }
                let pin_clone = pin.clone();
                let cfg_clone = cfg.clone();
                let stream_file_clone = args.stream_file.clone();
                let verbose = args.verbose;
                let prefer_level = args.prefer_level.unwrap_or(3).min(4);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, peer, &pin_clone, &cfg_clone,
                                                      verbose, stream_file_clone, prefer_level) {
                        eprintln!("[连接] 握手失败: {}", e);
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(e) => eprintln!("[监听] 接受连接失败: {}", e),
        }
    }
    drop(discovery);
    println!("{} 已安全退出", APP_NAME);
    Ok(())
}

#[cfg(windows)]
static SHUTDOWN: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

#[cfg(windows)]
fn install_ctrl_handler(flag: Arc<AtomicBool>) {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }
    extern "system" fn handler(_ctrl_type: u32) -> i32 {
        if let Some(flag) = SHUTDOWN.get() {
            flag.store(true, Ordering::Relaxed);
        }
        1
    }
    let _ = SHUTDOWN.set(flag);
    let _ = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
}

#[cfg(not(windows))]
fn install_ctrl_handler(_flag: Arc<AtomicBool>) {}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("参数错误: {}", e);
            std::process::exit(2);
        }
    };
    if args.help {
        print_help();
        return;
    }
    if args.version {
        println!("lanlink-agent {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.install_service {
        if let Err(e) = service_install() {
            eprintln!("{}", e);
            std::process::exit(1);
        }
        return;
    }
    if args.uninstall_service {
        if let Err(e) = service_uninstall() {
            eprintln!("{}", e);
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run(&args) {
        eprintln!("启动失败: {}", e);
        notify_fatal(&format!("LanLink 启动失败:\n{}\n\n详细信息见控制台输出。", e));
        std::process::exit(1);
    }
}

/// 双击启动且初始化失败时，用系统弹窗替代控制台一闪而过，便于用户看到原因。
#[cfg(windows)]
fn notify_fatal(message: &str) {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let text = wide(message);
    let caption = wide("LanLink");
    const MB_OK: u32 = 0x0;
    const MB_ICONERROR: u32 = 0x10;
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn notify_fatal(_message: &str) {}

// ============================================================ Win32 输入注入（真实 FFI 声明）

#[cfg(windows)]
pub mod win32 {
    pub const INPUT_MOUSE: u32 = 0;
    pub const INPUT_KEYBOARD: u32 = 1;
    pub const KEYEVENTF_UNICODE: u32 = 0x0004;
    pub const KEYEVENTF_KEYUP: u32 = 0x0002;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MOUSEINPUT {
        pub dx: i32,
        pub dy: i32,
        pub mouse_data: u32,
        pub dw_flags: u32,
        pub time: u32,
        pub dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct KEYBDINPUT {
        pub w_vk: u16,
        pub w_scan: u16,
        pub dw_flags: u32,
        pub time: u32,
        pub dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct HARDWAREINPUT {
        pub u_msg: u32,
        pub w_param_l: u16,
        pub w_param_h: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union InputUnion {
        pub mi: MOUSEINPUT,
        pub ki: KEYBDINPUT,
        pub hi: HARDWAREINPUT,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct INPUT {
        pub r#type: u32,
        pub u: InputUnion,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn SendInput(c_inputs: u32, p_inputs: *const INPUT, cb_size: i32) -> u32;
    }

    /// 通过 Unicode 直注向被控端发送文本（支持中文与 IME，不逐键模拟）。
    pub fn send_unicode_text(text: &str) -> Result<(), String> {
        let mut inputs: Vec<INPUT> = Vec::with_capacity(text.chars().count() * 2);
        for ch in text.chars() {
            let code = ch as u16;
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KEYBDINPUT {
                        w_vk: 0, w_scan: code, dw_flags: KEYEVENTF_UNICODE,
                        time: 0, dw_extra_info: 0,
                    },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KEYBDINPUT {
                        w_vk: 0, w_scan: code,
                        dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0, dw_extra_info: 0,
                    },
                },
            });
        }
        if inputs.is_empty() {
            return Ok(());
        }
        let size = std::mem::size_of::<INPUT>() as i32;
        let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size) };
        if sent as usize == inputs.len() {
            Ok(())
        } else {
            Err(format!("SendInput 仅发送 {}/{} 个事件", sent, inputs.len()))
        }
    }

    /// 按 USB HID usage 发送虚拟按键（简化映射：字母与数字键）。
    pub fn send_hid_key(hid_usage: u16, down: bool) -> Result<(), String> {
        let vk = match hid_usage {
            0x04..=0x1D => hid_usage + 0x3B,      // A-Z -> VK_A..VK_Z
            0x1E..=0x27 => hid_usage + 0x12,      // 1-9,0 -> VK_1..VK_0
            0x28 => 0x0D,                          // Enter
            0x29 => 0x1B,                          // Escape
            0x2B => 0x09,                          // Tab
            0x2C => 0x20,                          // Space
            0xE0 => 0x11,                          // LeftControl
            0xE1 => 0x10,                          // LeftShift
            0xE2 => 0x12,                          // LeftAlt
            _ => return Err(format!("暂不支持的 HID usage: 0x{:02X}", hid_usage)),
        };
        let flags = if down { 0 } else { KEYEVENTF_KEYUP };
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KEYBDINPUT {
                    w_vk: vk, w_scan: 0, dw_flags: flags, time: 0, dw_extra_info: 0,
                },
            },
        };
        let sent = unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) };
        if sent == 1 { Ok(()) } else { Err("SendInput 按键注入失败".into()) }
    }

}

#[cfg(not(windows))]
pub mod win32 {
    pub fn send_unicode_text(_text: &str) -> Result<(), String> {
        Err("SendInput 仅在 Windows 目标可用".into())
    }
    pub fn send_hid_key(_usage: u16, _down: bool) -> Result<(), String> {
        Err("SendInput 仅在 Windows 目标可用".into())
    }
}
