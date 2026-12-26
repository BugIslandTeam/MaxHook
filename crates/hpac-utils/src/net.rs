use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[must_use]
pub const fn port_from_win32_dword(raw: u32) -> u16 {
    let [lo, hi, _, _] = raw.to_le_bytes();
    u16::from_be(u16::from_le_bytes([lo, hi]))
}

#[must_use]
pub fn ipv4_from_win32_dword(raw: u32) -> String {
    Ipv4Addr::from(raw.to_ne_bytes()).to_string()
}

#[must_use]
pub fn ipv6_from_bytes(bytes: [u8; 16]) -> String {
    Ipv6Addr::from(bytes).to_string()
}

#[must_use]
pub fn is_loopback_ip(addr: &str) -> bool {
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[must_use]
pub fn is_unspecified_ip(addr: &str) -> bool {
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified())
}
