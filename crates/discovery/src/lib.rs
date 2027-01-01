//! mDNS / DNS-SD 局域网发现：报文编解码与 UDP 5353 广播/监听。
//! 服务类型 `_lanlink._udp.local.`，TXT 格式与 Android NsdDiscovery 一致。

use lanlink_core::{DeviceInfo, DEFAULT_PORT, PROTOCOL_VERSION};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const SERVICE_TYPE: &str = "_lanlink._udp.local";
pub const PTR_SERVICE_ENUM: &str = "_services._dns-sd._udp.local";

const T_A: u16 = 1;
const T_PTR: u16 = 12;
const T_TXT: u16 = 16;
const T_SRV: u16 = 33;
const C_IN: u16 = 1;
const C_FLUSH: u16 = 0x8001;

#[derive(Debug)]
pub enum DiscoveryError {
    Dns(String),
    Io(io::Error),
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiscoveryError::Dns(m) => write!(f, "DNS-SD 错误: {}", m),
            DiscoveryError::Io(e) => write!(f, "网络错误: {}", e),
        }
    }
}

impl std::error::Error for DiscoveryError {}
impl From<io::Error> for DiscoveryError {
    fn from(e: io::Error) -> Self {
        DiscoveryError::Io(e)
    }
}

pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        if bytes.len() > 63 {
            continue; // 跳过非法标签，保证报文可发送
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out
}

pub fn decode_name(data: &[u8], mut offset: usize) -> Result<(String, usize), DiscoveryError> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    let mut hops = 0usize;
    loop {
        if offset >= data.len() {
            return Err(DiscoveryError::Dns("DNS 名称越界".into()));
        }
        let length = data[offset];
        if length == 0 {
            if !jumped {
                end = offset + 1;
            }
            break;
        }
        if (length & 0xC0) == 0xC0 {
            if offset + 1 >= data.len() {
                return Err(DiscoveryError::Dns("压缩指针截断".into()));
            }
            let ptr = (((length & 0x3F) as usize) << 8) | (data[offset + 1] as usize);
            if !jumped {
                end = offset + 2;
                jumped = true;
            }
            offset = ptr;
            hops += 1;
            if hops > 16 {
                return Err(DiscoveryError::Dns("压缩指针循环".into()));
            }
            continue;
        }
        offset += 1;
        if offset + length as usize > data.len() {
            return Err(DiscoveryError::Dns("标签越界".into()));
        }
        let label = std::str::from_utf8(&data[offset..offset + length as usize])
            .map_err(|_| DiscoveryError::Dns("非法 UTF-8 标签".into()))?;
        labels.push(label.to_string());
        offset += length as usize;
    }
    Ok((labels.join("."), end))
}

pub fn encode_txt(txt: &BTreeMap<String, String>) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in txt {
        if v.is_empty() {
            continue;
        }
        let mut raw = format!("{}={}", k, v).into_bytes();
        if raw.len() > 255 {
            raw.truncate(255);
        }
        out.push(raw.len() as u8);
        out.extend_from_slice(&raw);
    }
    out
}

pub fn decode_txt(raw: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let len = raw[pos] as usize;
        pos += 1;
        if pos + len > raw.len() {
            break;
        }
        let item = &raw[pos..pos + len];
        pos += len;
        if let Some(eq) = item.iter().position(|b| *b == b'=') {
            let k = String::from_utf8_lossy(&item[..eq]).to_string();
            let v = String::from_utf8_lossy(&item[eq + 1..]).to_string();
            map.insert(k, v);
        }
    }
    map
}

fn build_rr(name: &str, rrtype: u16, ttl: u32, rdata: &[u8], flush: bool) -> Vec<u8> {
    let mut out = encode_name(name);
    out.extend_from_slice(&rrtype.to_be_bytes());
    out.extend_from_slice(&if flush { C_FLUSH } else { C_IN }.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

pub fn build_query() -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[5] = 1; // QDCOUNT = 1
    out.extend_from_slice(&encode_name(SERVICE_TYPE));
    out.extend_from_slice(&T_PTR.to_be_bytes());
    out.extend_from_slice(&C_IN.to_be_bytes());
    out
}

pub fn build_announcement(info: &DeviceInfo, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let instance = format!("LanLink-{}", info.name);
    let fqdn = format!("{}.{}", instance, SERVICE_TYPE);
    let hostname = instance.clone();
    // SRV RDATA: priority(2) weight(2) port(2) target
    let mut srv = vec![0u8, 0, 0, 0, (info.port >> 8) as u8, info.port as u8];
    srv.extend_from_slice(&encode_name(&hostname));
    let records = [
        build_rr(SERVICE_TYPE, T_PTR, ttl, &encode_name(&fqdn), false),
        build_rr(PTR_SERVICE_ENUM, T_PTR, ttl, &encode_name(SERVICE_TYPE), false),
        build_rr(&fqdn, T_SRV, ttl, &srv, true),
        build_rr(&fqdn, T_TXT, ttl, &encode_txt(&info.txt_map()), true),
        build_rr(&hostname, T_A, ttl, &ip.octets(), true),
    ];
    let mut out = vec![0u8; 12];
    out[2] = 0x84; // QR + AA
    out[7] = records.len() as u8; // ANCOUNT
    for rec in &records {
        out.extend_from_slice(rec);
    }
    out
}

#[derive(Debug, Default)]
pub struct ParsedMessage {
    pub answers: Vec<Answer>,
}

#[derive(Debug)]
pub struct Answer {
    pub name: String,
    pub rrtype: u16,
    pub ttl: u32,
    pub target: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub txt: Option<BTreeMap<String, String>>,
    pub ip: Option<String>,
}

pub fn parse_message(data: &[u8]) -> Result<ParsedMessage, DiscoveryError> {
    if data.len() < 12 {
        return Err(DiscoveryError::Dns("报文过短".into()));
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let ns = u16::from_be_bytes([data[8], data[9]]) as usize;
    let ar = u16::from_be_bytes([data[10], data[11]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, next) = decode_name(data, pos)?;
        pos = next + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..(an + ns + ar) {
        let (name, next) = decode_name(data, pos)?;
        pos = next;
        if pos + 10 > data.len() {
            break;
        }
        let rrtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            break;
        }
        let rdata = &data[pos..pos + rdlen];
        pos += rdlen;
        let mut ans = Answer {
            name, rrtype, ttl,
            target: None, host: None, port: None, txt: None, ip: None,
        };
        match rrtype {
            T_PTR => ans.target = Some(decode_name(rdata, 0)?.0),
            T_SRV if rdata.len() >= 6 => {
                ans.port = Some(u16::from_be_bytes([rdata[4], rdata[5]]));
                ans.host = Some(decode_name(rdata, 6)?.0);
            }
            T_TXT => ans.txt = Some(decode_txt(rdata)),
            T_A if rdata.len() == 4 => {
                ans.ip = Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
            }
            _ => {}
        }
        answers.push(ans);
    }
    Ok(ParsedMessage { answers })
}

pub fn services_from_message(data: &[u8]) -> Vec<DeviceInfo> {
    let parsed = match parse_message(data) {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let mut srv: BTreeMap<String, (String, u16)> = BTreeMap::new();
    let mut txt: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut ips: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for ans in parsed.answers {
        if ans.rrtype == T_SRV {
            if let (Some(host), Some(port)) = (ans.host, ans.port) {
                srv.insert(ans.name, (host, port));
            }
        } else if ans.rrtype == T_TXT {
            if let Some(map) = ans.txt {
                txt.insert(ans.name, map);
            }
        } else if ans.rrtype == T_A {
            if let Some(ip) = ans.ip {
                ips.entry(ans.name).or_default().push(ip);
            }
        }
    }
    let mut out = Vec::new();
    for (fqdn, (host, port)) in srv {
        if let Some(map) = txt.get(&fqdn) {
            if let Some(mut info) = DeviceInfo::from_txt(map, &host, port) {
                if let Some(list) = ips.get(&host) {
                    info.ips = list.clone();
                }
                out.push(info);
            }
        }
    }
    out
}

/// mDNS 守护线程：周期性广播公告与查询，收到其他设备公告时通过 channel 上报。
pub struct MdnsDaemon {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// 绑定 mDNS（UDP 5353）套接字。
/// Windows 上 5353 通常已被系统 DNS Client / Bonjour 等占用且默认独占，必须显式设置
/// `SO_REUSEADDR` 后再 bind；std 的 `UdpSocket::bind` 无法在 bind 前设置该选项，
/// 因此 Windows 目标直接用 WinSock 创建套接字并转换为 std 类型。
fn bind_mdns_socket() -> io::Result<UdpSocket> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::FromRawSocket;

        #[repr(C)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAStartup(version_requested: u16, data: *mut u8) -> i32;
            fn socket(af: i32, ty: i32, protocol: i32) -> usize;
            fn setsockopt(s: usize, level: i32, optname: i32, optval: *const c_void, optlen: i32) -> i32;
            fn bind(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
            fn closesocket(s: usize) -> i32;
            fn WSAGetLastError() -> i32;
        }

        const AF_INET: i32 = 2;
        const SOCK_DGRAM: i32 = 2;
        const IPPROTO_UDP: i32 = 17;
        const SOL_SOCKET: i32 = 0xFFFF;
        const SO_REUSEADDR: i32 = 0x0004;
        const INVALID_SOCKET: usize = !0usize;

        unsafe {
            let mut wsa_data = [0u8; 512];
            let _ = WSAStartup(0x0202, wsa_data.as_mut_ptr());
            let s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if s == INVALID_SOCKET {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
            let one: i32 = 1;
            if setsockopt(s, SOL_SOCKET, SO_REUSEADDR,
                          &one as *const i32 as *const c_void, 4) != 0 {
                let err = io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(err);
            }
            let addr = SockAddrIn {
                sin_family: AF_INET as u16,
                sin_port: MDNS_PORT.to_be(),
                sin_addr: 0, // INADDR_ANY
                sin_zero: [0u8; 8],
            };
            if bind(s, &addr, std::mem::size_of::<SockAddrIn>() as i32) != 0 {
                let err = io::Error::from_raw_os_error(WSAGetLastError());
                closesocket(s);
                return Err(err);
            }
            Ok(UdpSocket::from_raw_socket(s as _))
        }
    }
    #[cfg(not(windows))]
    {
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT))
    }
}

/// 探测本机默认路由出口 IPv4，用于在公告中写入手机可直接连接的局域网地址。
pub fn detect_local_ipv4() -> Ipv4Addr {
    for target in ["8.8.8.8:80", "192.168.0.1:80", "10.0.0.1:80", "172.16.0.1:80"] {
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                    let ip = *local.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

impl MdnsDaemon {
    pub fn start(info: DeviceInfo, sender: Sender<DeviceInfo>) -> Result<Self, DiscoveryError> {
        let sock = bind_mdns_socket()?;
        sock.set_multicast_loop_v4(true)?;
        sock.set_multicast_ttl_v4(1)?;
        sock.join_multicast_v4(&MDNS_GROUP, &Ipv4Addr::UNSPECIFIED)?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))?;
        let adv_ip = detect_local_ipv4();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let handle = thread::spawn(move || {
            let target = SocketAddr::V4(SocketAddrV4::new(MDNS_GROUP, MDNS_PORT));
            let mut last_announce = Instant::now() - Duration::from_secs(60);
            let mut last_query = Instant::now() - Duration::from_secs(60);
            let mut buf = [0u8; 65535];
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                if last_announce.elapsed() >= Duration::from_secs(30) {
                    let packet = build_announcement(&info, adv_ip, 120);
                    let _ = sock.send_to(&packet, target);
                    last_announce = Instant::now();
                }
                if last_query.elapsed() >= Duration::from_secs(30) {
                    let _ = sock.send_to(&build_query(), target);
                    last_query = Instant::now();
                }
                match sock.recv_from(&mut buf) {
                    Ok((n, addr)) => {
                        for mut dev in services_from_message(&buf[..n]) {
                            if dev.device_id == info.device_id {
                                continue;
                            }
                            if dev.ips.is_empty() {
                                dev.ips.push(addr.ip().to_string());
                            }
                            let _ = sender.send(dev);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                }
            }
        });
        Ok(Self { stop, handle: Some(handle) })
    }

    pub fn stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for MdnsDaemon {
    fn drop(&mut self) {
        self.stop();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn make_device(name: &str, device_id: &str, fingerprint: &str) -> DeviceInfo {
    DeviceInfo {
        device_id: device_id.to_string(),
        name: name.to_string(),
        os: format!("win/{}", env!("CARGO_PKG_VERSION")),
        caps: vec!["agent".into(), "ctrl".into(), "clip".into(), "audio".into()],
        fingerprint: fingerprint.to_string(),
        host: "localhost".into(),
        port: DEFAULT_PORT,
        ips: Vec::new(),
        ttl: 60,
    }
}

pub fn protocol_version() -> u32 {
    PROTOCOL_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DeviceInfo {
        let mut info = make_device("Office-PC", "9f2a", "fp-9f2a");
        info.os = "win/10.0".into();
        info
    }

    #[test]
    fn txt_roundtrip() {
        let map = sample().txt_map();
        assert_eq!(decode_txt(&encode_txt(&map)), map);
    }

    #[test]
    fn announcement_roundtrip() {
        let info = sample();
        let pkt = build_announcement(&info, Ipv4Addr::new(192, 168, 1, 23), 120);
        let parsed = parse_message(&pkt).unwrap();
        assert_eq!(parsed.answers.len(), 5);
        let found = services_from_message(&pkt);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Office-PC");
        assert_eq!(found[0].port, DEFAULT_PORT);
        assert_eq!(found[0].ips, vec!["192.168.1.23"]);
        assert_eq!(found[0].caps, vec!["agent", "ctrl", "clip", "audio"]);
    }

    #[test]
    fn query_header() {
        let q = build_query();
        assert_eq!(&q[0..2], &[0, 0]);
        assert_eq!(q[5], 1);
    }
}
