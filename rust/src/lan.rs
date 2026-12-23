use anyhow::{Result, ensure};
use cipherdrop::Control;
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};
use std::{
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 24, 13, 30);
const PORT: u16 = 8767;
const SERVICE: &str = "secure-transfer/1";
pub fn addresses() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut result = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = i.addr {
            if a.ip.is_private() {
                result.push((a.ip, a.netmask))
            }
        }
    }
    result.push((Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST));
    result
}
fn multicast(ip: Ipv4Addr) -> Result<UdpSocket> {
    ensure!(ip.is_private(), "本机没有可用局域网，请手动填写地址");
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into())?;
    sock.set_multicast_if_v4(&ip)?;
    sock.join_multicast_v4(&GROUP, &ip)?;
    sock.set_multicast_ttl_v4(1)?;
    sock.set_read_timeout(Some(Duration::from_millis(300)))?;
    Ok(sock.into())
}
pub fn discover(ip: Ipv4Addr, mask: Ipv4Addr) -> Result<Vec<String>> {
    let socket = multicast(ip)?;
    let probe = json!({"service":SERVICE,"id":hex::encode(cipherdrop::identity()?),"probe":true});
    socket.send_to(probe.to_string().as_bytes(), (GROUP, PORT))?;
    let start = Instant::now();
    let mut found = Vec::new();
    while start.elapsed() < Duration::from_millis(3200) {
        let mut b = [0; 769];
        if let Ok((n, addr)) = socket.recv_from(&mut b) {
            let std::net::IpAddr::V4(src) = addr.ip() else {
                continue;
            };
            if n > 768 || src == ip || !src.is_private() || (src & mask) != (ip & mask) {
                continue;
            }
            if let Ok(m) = serde_json::from_slice::<Value>(&b[..n]) {
                if m["service"] == SERVICE
                    && m["pairing"] == true
                    && m["port"] == 8765
                    && m["pairPort"] == 8766
                    && m["id"]
                        .as_str()
                        .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                    && !found.contains(&src.to_string())
                    && found.len() < 32
                {
                    found.push(src.to_string())
                }
            }
        }
    }
    Ok(found)
}
pub fn advertise(ip: Ipv4Addr, c: Arc<Control>) -> Result<()> {
    let sock = multicast(ip)?;
    let id = hex::encode(cipherdrop::identity()?);
    let offer=json!({"service":SERVICE,"id":id,"name":"CipherDrop","port":8765,"pairPort":8766,"pairing":true}).to_string();
    let mut last = Instant::now() - Duration::from_secs(5);
    while c.listening.load(Ordering::Relaxed) {
        if last.elapsed() >= Duration::from_secs(3) {
            sock.send_to(offer.as_bytes(), (GROUP, PORT))?;
            last = Instant::now()
        }
        std::thread::sleep(Duration::from_millis(180));
    }
    let offline = json!({"service":SERVICE,"id":id,"offline":true});
    sock.send_to(offline.to_string().as_bytes(), (GROUP, PORT))?;
    Ok(())
}
