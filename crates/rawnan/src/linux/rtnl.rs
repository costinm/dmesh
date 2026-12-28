//! Moved from `lmesh-wifi/src/radio.rs` (see notes/plans/lmesh-wifi-extraction.md).
#![allow(clippy::too_many_arguments)]
use super::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NlMsgErr {
    pub error: i32,
    pub msg: NlMsgHdr,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtAttrHdr {
    pub rta_len: u16,
    pub rta_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_STATIC: u8 = 4;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RTN_UNICAST: u8 = 1;
pub const RTNH_F_ONLINK: u32 = 4;

#[derive(Debug)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

pub fn link_local_from_mac(mac: [u8; 6]) -> std::net::Ipv6Addr {
    let mut bytes = [0_u8; 16];
    bytes[0] = 0xfe;
    bytes[1] = 0x80;
    bytes[8] = mac[0] ^ 0x02;
    bytes[9] = mac[1];
    bytes[10] = mac[2];
    bytes[11] = 0xff;
    bytes[12] = 0xfe;
    bytes[13] = mac[3];
    bytes[14] = mac[4];
    bytes[15] = mac[5];
    std::net::Ipv6Addr::from(bytes)
}

pub fn link_local_from_device_id(device_id: &[u8]) -> Option<std::net::Ipv6Addr> {
    if device_id.len() < 8 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    bytes[0] = 0xfe;
    bytes[1] = 0x80;
    bytes[8..16].copy_from_slice(&device_id[..8]);
    if bytes[8..16] == [0_u8; 8] {
        bytes[15] = 1;
    }
    Some(std::net::Ipv6Addr::from(bytes))
}

pub fn link_local_from_host_index(index: u16) -> Option<std::net::Ipv6Addr> {
    if index == 0 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    bytes[0] = 0xfe;
    bytes[1] = 0x80;
    let be = index.to_be_bytes();
    bytes[14] = be[0];
    bytes[15] = be[1];
    Some(std::net::Ipv6Addr::from(bytes))
}

fn interface_inet6_entries(iface: &str) -> Vec<(std::net::Ipv6Addr, u32)> {
    let Ok(contents) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return Vec::new();
    };
    contents
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() != 6 || fields[5] != iface || fields[0].len() != 32 {
                return None;
            }
            let flags = u32::from_str_radix(fields[4], 16).ok()?;
            let mut bytes = [0_u8; 16];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&fields[0][index * 2..index * 2 + 2], 16).ok()?;
            }
            Some((std::net::Ipv6Addr::from(bytes), flags))
        })
        .collect()
}

fn parse_if_inet6_has_ready_global(contents: &str, iface: &str) -> bool {
    contents.lines().any(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 6 || fields[5] != iface || fields[0].len() != 32 {
            return false;
        }
        let (Ok(scope), Ok(flags)) = (
            u32::from_str_radix(fields[3], 16),
            u32::from_str_radix(fields[4], 16),
        ) else {
            return false;
        };
        if scope != 0x00 || (flags & (IPV6_ADDR_TENTATIVE | IPV6_ADDR_DEPRECATED)) != 0 {
            return false;
        }
        let mut bytes = [0_u8; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let Ok(value) = u8::from_str_radix(&fields[0][index * 2..index * 2 + 2], 16) else {
                return false;
            };
            *byte = value;
        }
        let addr = std::net::Ipv6Addr::from(bytes);
        !addr.is_unicast_link_local() && !addr.is_loopback() && !addr.is_unspecified()
    })
}

pub fn has_ready_global_ipv6(iface: &str) -> bool {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|contents| parse_if_inet6_has_ready_global(&contents, iface))
        .unwrap_or(false)
}

fn parse_ipv6_route_has_default(contents: &str, iface: &str) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;
    contents.lines().any(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() != 10
            || fields[9] != iface
            || fields[0] != "00000000000000000000000000000000"
            || fields[1] != "00"
        {
            return false;
        }
        let Ok(flags) = u32::from_str_radix(fields[8], 16) else {
            return false;
        };
        (flags & RTF_UP) != 0 && (flags & RTF_REJECT) == 0
    })
}

pub fn has_ipv6_default_route(iface: &str) -> bool {
    std::fs::read_to_string("/proc/net/ipv6_route")
        .map(|contents| parse_ipv6_route_has_default(&contents, iface))
        .unwrap_or(false)
}

pub fn build_router_solicitation_packet(source_mac: Option<[u8; 6]>) -> Vec<u8> {
    // Kernel computes ICMPv6 checksum for IPPROTO_ICMPV6 raw sockets.
    let mut pkt = vec![133, 0, 0, 0, 0, 0, 0, 0];
    if let Some(mac) = source_mac {
        // RFC 4861 §4.6.1 Source Link-Layer Address option (type 1, length 1 = 8 bytes).
        pkt.extend_from_slice(&[1, 1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]);
    }
    pkt
}

pub fn send_ipv6_router_solicitation(iface: &str) -> std::result::Result<(), String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let idx = ifindex(iface).map_err(|error| error.to_string())?;
    // RFC 4861 §4.1 forbids SLLAO when source address is unspecified (::).
    let source_mac = if ready_link_local_address(iface).is_some() {
        iface_mac(iface).ok()
    } else {
        None
    };
    let packet = build_router_solicitation_packet(source_mac);
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::IPPROTO_ICMPV6) };
    if raw < 0 {
        return Err(format!(
            "open ICMPv6 socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    if let Ok(iface_c) = std::ffi::CString::new(iface.as_bytes()) {
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                iface_c.as_ptr().cast(),
                iface_c.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EPERM) {
                return Err(format!("SO_BINDTODEVICE({iface}): {err}"));
            }
        }
    }

    let mcast_if: libc::c_uint = idx;
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            (&mcast_if as *const libc::c_uint).cast(),
            std::mem::size_of_val(&mcast_if) as libc::socklen_t,
        )
    } < 0
    {
        return Err(format!(
            "IPV6_MULTICAST_IF({iface}): {}",
            std::io::Error::last_os_error()
        ));
    }

    // RFC 4861 requires hop limit 255 on Router Solicitations.
    let hops: libc::c_int = 255;
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            (&hops as *const libc::c_int).cast(),
            std::mem::size_of_val(&hops) as libc::socklen_t,
        )
    } < 0
    {
        return Err(format!(
            "IPV6_MULTICAST_HOPS(255): {}",
            std::io::Error::last_os_error()
        ));
    }

    let mcast_loop: libc::c_int = 0;
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_LOOP,
            (&mcast_loop as *const libc::c_int).cast(),
            std::mem::size_of_val(&mcast_loop) as libc::socklen_t,
        )
    };

    // Do NOT set IPV6_CHECKSUM on IPPROTO_ICMPV6; Linux always computes it and returns EINVAL.
    let mut dest: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    dest.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    dest.sin6_addr = libc::in6_addr {
        s6_addr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    };
    dest.sin6_scope_id = idx;

    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&dest as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(format!(
            "sendto ff02::2%{iface}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if sent as usize != packet.len() {
        return Err(format!(
            "short ICMPv6 RS send on {iface}: sent {sent}, expected {}",
            packet.len()
        ));
    }
    Ok(())
}

pub fn ready_link_local_address(iface: &str) -> Option<std::net::Ipv6Addr> {
    interface_inet6_entries(iface)
        .into_iter()
        .find_map(|(addr, flags)| {
            (addr.is_unicast_link_local() && flags & IPV6_ADDR_TENTATIVE == 0).then_some(addr)
        })
}

pub fn ready_specific_link_local_address(iface: &str, target: std::net::Ipv6Addr) -> bool {
    interface_inet6_entries(iface)
        .into_iter()
        .any(|(addr, flags)| addr == target && flags & IPV6_ADDR_TENTATIVE == 0)
}

pub fn wait_for_link_local_address(iface: &str, attempts: usize) -> Option<std::net::Ipv6Addr> {
    for attempt in 0..attempts.max(1) {
        if let Some(address) = ready_link_local_address(iface) {
            return Some(address);
        }
        if attempt + 1 != attempts.max(1) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    None
}

/// Keep scoped UDP6 usable after USB/driver resets that leave an administratively
/// up Wi-Fi STA without the normally automatic IPv6 link-local address.
pub fn ensure_link_local_address(iface: &str) -> Result<String> {
    if let Some(address) = wait_for_link_local_address(iface, 10) {
        return Ok(address.to_string());
    }
    let address = link_local_from_mac(iface_mac(iface)?);
    set_ipv6_link_local_address(iface, address).map_err(anyhow::Error::msg)?;
    wait_for_link_local_address(iface, 30)
        .map(|address| address.to_string())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "IPv6 link-local address {address}%{iface} did not become non-tentative"
            )
        })
}

/// Ensure a deterministic, non-tentative IPv6 link-local address (`target`) is
/// assigned to `iface` across link resets and Wi-Fi mode transitions.
pub fn ensure_stable_link_local_address(
    iface: &str,
    target: std::net::Ipv6Addr,
) -> Result<std::net::Ipv6Addr> {
    if !target.is_unicast_link_local() {
        bail!("address {target} is not a unicast IPv6 link-local address");
    }
    if ready_specific_link_local_address(iface, target) {
        return Ok(target);
    }
    set_ipv6_link_local_address(iface, target).map_err(anyhow::Error::msg)?;
    for attempt in 0..30 {
        if ready_specific_link_local_address(iface, target) {
            return Ok(target);
        }
        if attempt + 1 != 30 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    bail!("stable IPv6 link-local address {target}%{iface} did not become non-tentative")
}

/// List non-unspecified IPv4 addresses and prefix lengths configured on `iface`.
pub fn list_interface_ipv4_addresses(iface: &str) -> Vec<(std::net::Ipv4Addr, u8)> {
    let mut out = Vec::new();
    unsafe {
        let mut head = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
                let name = std::ffi::CStr::from_ptr(entry.ifa_name).to_string_lossy();
                if name == iface && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET {
                    let sin = *(entry.ifa_addr as *const libc::sockaddr_in);
                    let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let prefix = if !entry.ifa_netmask.is_null()
                        && (*entry.ifa_netmask).sa_family as i32 == libc::AF_INET
                    {
                        let mask = *(entry.ifa_netmask as *const libc::sockaddr_in);
                        u32::from_be(mask.sin_addr.s_addr).leading_ones() as u8
                    } else {
                        32
                    };
                    if !out.contains(&(ip, prefix)) {
                        out.push((ip, prefix));
                    }
                }
            }
            current = entry.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

pub fn interface_link_status(iface: &str) -> Value {
    match ifindex(iface) {
        Ok(ifindex) => match get_link_flags(ifindex as i32) {
            Ok(flags) => {
                let mut names = Vec::new();
                if flags & IFF_UP != 0 {
                    names.push("UP");
                }
                if flags & libc::IFF_RUNNING as u32 != 0 {
                    names.push("RUNNING");
                }
                if flags & libc::IFF_LOOPBACK as u32 != 0 {
                    names.push("LOOPBACK");
                }
                json!({
                    "ok": true,
                    "backend": "rtnetlink",
                    "iface": iface,
                    "ifindex": ifindex,
                    // Preserve the established operator/test presentation
                    // while sourcing it directly from RTM_GETLINK.
                    "stdout": format!("{ifindex}: {iface}: <{}>", names.join(",")),
                    "flags": flags,
                })
            }
            Err(error) => {
                json!({"ok": false, "backend": "rtnetlink", "iface": iface, "ifindex": ifindex, "error": error})
            }
        },
        Err(error) => json!({
            "ok": false,
            "backend": "rtnetlink",
            "iface": iface,
            "error": format!("{error:#}"),
        }),
    }
}

pub fn get_link_flags(ifindex: i32) -> std::result::Result<u32, String> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open rtnetlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let info_len = std::mem::size_of::<IfInfoMsg>();
    let header = NlMsgHdr {
        nlmsg_len: (header_len + info_len) as u32,
        nlmsg_type: libc::RTM_GETLINK,
        nlmsg_flags: NLM_F_REQUEST,
        nlmsg_seq: 2,
        nlmsg_pid: 0,
    };
    let mut info: IfInfoMsg = unsafe { std::mem::zeroed() };
    info.ifi_family = libc::AF_UNSPEC as u8;
    info.ifi_index = ifindex;
    let mut request = Vec::with_capacity(header_len + info_len);
    append_struct(&mut request, &header);
    append_struct(&mut request, &info);
    let sent = unsafe {
        libc::send(
            fd,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if sent != request.len() as isize {
        let error = if sent < 0 {
            std::io::Error::last_os_error().to_string()
        } else {
            "short RTM_GETLINK write".to_owned()
        };
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let mut response = [0_u8; 4096];
    let read = unsafe {
        libc::recv(
            fd,
            response.as_mut_ptr() as *mut libc::c_void,
            response.len(),
            0,
        )
    };
    unsafe {
        libc::close(fd);
    }
    if read < 0 {
        return Err(format!(
            "read RTM_GETLINK: {}",
            std::io::Error::last_os_error()
        ));
    }
    let response = &response[..read as usize];
    if response.len() < header_len + info_len {
        return Err("short RTM_GETLINK response".to_owned());
    }
    let header = unsafe { std::ptr::read_unaligned(response.as_ptr() as *const NlMsgHdr) };
    if header.nlmsg_type == NLMSG_ERROR {
        return Err("RTM_GETLINK returned netlink error".to_owned());
    }
    if header.nlmsg_type != libc::RTM_NEWLINK {
        return Err(format!(
            "unexpected RTM_GETLINK response type {}",
            header.nlmsg_type
        ));
    }
    let info =
        unsafe { std::ptr::read_unaligned(response[header_len..].as_ptr() as *const IfInfoMsg) };
    Ok(info.ifi_flags)
}

pub fn list_rtnetlink_interfaces() -> std::result::Result<Vec<Value>, String> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open rtnetlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let info_len = std::mem::size_of::<IfInfoMsg>();
    let header = NlMsgHdr {
        nlmsg_len: (header_len + info_len) as u32,
        nlmsg_type: libc::RTM_GETLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: 3,
        nlmsg_pid: 0,
    };
    let mut info: IfInfoMsg = unsafe { std::mem::zeroed() };
    info.ifi_family = libc::AF_UNSPEC as u8;
    let mut request = Vec::with_capacity(header_len + info_len);
    append_struct(&mut request, &header);
    append_struct(&mut request, &info);
    let sent = unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) };
    if sent != request.len() as isize {
        let error = if sent < 0 {
            std::io::Error::last_os_error().to_string()
        } else {
            "short RTM_GETLINK dump write".to_owned()
        };
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }

    let mut interfaces = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if read < 0 {
            let error = std::io::Error::last_os_error().to_string();
            unsafe {
                libc::close(fd);
            }
            return Err(format!("read RTM_GETLINK dump: {error}"));
        }
        let mut bytes = &buffer[..read as usize];
        while bytes.len() >= header_len {
            let message = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const NlMsgHdr) };
            let length = message.nlmsg_len as usize;
            if length < header_len || length > bytes.len() {
                unsafe {
                    libc::close(fd);
                }
                return Err("malformed RTM_GETLINK dump message".to_owned());
            }
            match message.nlmsg_type {
                NLMSG_DONE => {
                    unsafe {
                        libc::close(fd);
                    }
                    return Ok(interfaces);
                }
                NLMSG_ERROR => {
                    unsafe {
                        libc::close(fd);
                    }
                    return Err("RTM_GETLINK dump returned netlink error".to_owned());
                }
                kind if kind == libc::RTM_NEWLINK => {
                    if length >= header_len + info_len {
                        let info = unsafe {
                            std::ptr::read_unaligned(
                                bytes[header_len..].as_ptr() as *const IfInfoMsg
                            )
                        };
                        let mut name = None;
                        let mut mac = None;
                        let mut attrs = &bytes[header_len + info_len..length];
                        while attrs.len() >= std::mem::size_of::<RtAttrHdr>() {
                            let attr = unsafe {
                                std::ptr::read_unaligned(attrs.as_ptr() as *const RtAttrHdr)
                            };
                            let attr_len = attr.rta_len as usize;
                            if attr_len < std::mem::size_of::<RtAttrHdr>() || attr_len > attrs.len()
                            {
                                break;
                            }
                            let payload = &attrs[std::mem::size_of::<RtAttrHdr>()..attr_len];
                            match attr.rta_type & NLA_TYPE_MASK {
                                1 if payload.len() == 6 => {
                                    mac = Some(
                                        payload
                                            .iter()
                                            .map(|byte| format!("{byte:02x}"))
                                            .collect::<Vec<_>>()
                                            .join(":"),
                                    )
                                }
                                3 => {
                                    name = std::ffi::CStr::from_bytes_until_nul(payload)
                                        .ok()
                                        .and_then(|name| name.to_str().ok())
                                        .map(str::to_owned)
                                }
                                _ => {}
                            }
                            let aligned = (attr_len + 3) & !3;
                            if aligned > attrs.len() {
                                break;
                            }
                            attrs = &attrs[aligned..];
                        }
                        interfaces.push(json!({"ifindex": info.ifi_index, "iface": name, "mac": mac, "flags": info.ifi_flags}));
                    }
                }
                _ => {}
            }
            let aligned = (length + 3) & !3;
            if aligned > bytes.len() {
                break;
            }
            bytes = &bytes[aligned..];
        }
    }
}

pub fn link_state_result(iface: &str, up: bool) -> Value {
    match set_link_state(iface, up) {
        Ok(output) => json!({
            "ok": true,
            "backend": "rtnetlink",
            "iface": iface,
            "state": if up { "up" } else { "down" },
            "stdout": output.stdout,
        }),
        Err(error) => json!({
            "ok": false,
            "backend": "rtnetlink",
            "iface": iface,
            "state": if up { "up" } else { "down" },
            "error": error,
        }),
    }
}

/// Request an administrative link-up and confirm it through a fresh
/// RTM_GETLINK read. USB Wi-Fi drivers can deliver a delayed or dropped ACK
/// while applying the state transition, so neither an ACK nor a timeout alone
/// is authoritative. Keep recovery bounded and retain every attempt for
/// operator diagnosis.
pub fn link_up_confirmed(iface: &str, attempts: usize) -> Value {
    if let Ok(index) = ifindex(iface)
        && get_link_flags(index as i32).is_ok_and(|flags| flags & IFF_UP != 0)
    {
        return json!({"ok": true, "backend": "rtnetlink", "iface": iface, "state": "up", "attempts": []});
    }
    let attempts = attempts.clamp(1, 3);
    let mut history = Vec::with_capacity(attempts);
    for attempt in 1..=attempts {
        let request = link_state_result(iface, true);
        let observed = ifindex(iface)
            .and_then(|index| get_link_flags(index as i32).map_err(anyhow::Error::msg));
        let up = observed.as_ref().is_ok_and(|flags| flags & IFF_UP != 0);
        history.push(json!({
            "attempt": attempt,
            "request": request,
            "flags": observed.as_ref().ok().copied(),
            "up": up,
            "read_error": observed.as_ref().err().map(|error| error.to_string()),
        }));
        if up {
            return json!({"ok": true, "backend": "rtnetlink", "iface": iface, "state": "up", "attempts": history});
        }
        if attempt != attempts {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    json!({"ok": false, "backend": "rtnetlink", "iface": iface, "state": "up", "attempts": history})
}

pub fn set_link_up(iface: &str) -> std::result::Result<CommandOutput, String> {
    set_link_state(iface, true)
}

pub fn set_link_state(iface: &str, up: bool) -> std::result::Result<CommandOutput, String> {
    let iface_c = std::ffi::CString::new(iface.as_bytes())
        .map_err(|_| format!("interface name contains NUL byte: {iface:?}"))?;
    let ifindex = unsafe { libc::if_nametoindex(iface_c.as_ptr()) };
    if ifindex == 0 {
        return Err(format!(
            "if_nametoindex({iface}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed to open rtnetlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }

    let result = unsafe { send_setlink_state(fd, ifindex as i32, up) };
    unsafe {
        libc::close(fd);
    }
    result.map(|()| CommandOutput {
        status: Some(0),
        stdout: format!(
            "set {iface} {} via rtnetlink",
            if up { "up" } else { "down" }
        ),
        stderr: String::new(),
    })
}

pub fn set_ipv4_address(
    iface: &str,
    address: std::net::Ipv4Addr,
    prefix: u8,
) -> std::result::Result<CommandOutput, String> {
    let ifindex = ifindex(iface).map_err(|error| error.to_string())?;
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed to open rtnetlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }

    let result = unsafe { send_setaddr(fd, ifindex, address, prefix) };
    unsafe {
        libc::close(fd);
    }
    result.map(|()| CommandOutput {
        status: Some(0),
        stdout: format!("set {iface} IPv4 address {address}/{prefix} via rtnetlink"),
        stderr: String::new(),
    })
}

pub fn set_ipv6_link_local_address(
    iface: &str,
    address: std::net::Ipv6Addr,
) -> std::result::Result<CommandOutput, String> {
    set_ipv6_address(iface, address, 64, true)
}

pub fn set_ipv6_address(
    iface: &str,
    address: std::net::Ipv6Addr,
    prefix: u8,
    nodad: bool,
) -> std::result::Result<CommandOutput, String> {
    let ifindex = ifindex(iface).map_err(|error| error.to_string())?;
    let fd = open_rtnetlink_socket()?;
    let result = unsafe { send_setaddr6_with_prefix(fd, ifindex, address, prefix, nodad) };
    unsafe {
        libc::close(fd);
    }
    result.map(|()| CommandOutput {
        status: Some(0),
        stdout: format!("set {iface} IPv6 {address}/{prefix} via rtnetlink"),
        stderr: String::new(),
    })
}

pub fn replace_ipv4_default_route(
    iface: &str,
    gateway: std::net::Ipv4Addr,
    onlink: bool,
) -> std::result::Result<CommandOutput, String> {
    let ifindex = ifindex(iface).map_err(|error| error.to_string())?;
    let fd = open_rtnetlink_socket()?;
    let flags = if onlink { RTNH_F_ONLINK } else { 0 };
    let result = unsafe {
        send_replace_default_route(fd, libc::AF_INET as u8, ifindex, &gateway.octets(), flags)
    };
    unsafe {
        libc::close(fd);
    }
    result.map(|()| CommandOutput {
        status: Some(0),
        stdout: format!("set {iface} default route via {gateway} via rtnetlink"),
        stderr: String::new(),
    })
}

pub fn replace_ipv6_default_route(
    iface: &str,
    gateway: std::net::Ipv6Addr,
) -> std::result::Result<CommandOutput, String> {
    let ifindex = ifindex(iface).map_err(|error| error.to_string())?;
    let fd = open_rtnetlink_socket()?;
    let result = unsafe {
        send_replace_default_route(fd, libc::AF_INET6 as u8, ifindex, &gateway.octets(), 0)
    };
    unsafe {
        libc::close(fd);
    }
    result.map(|()| CommandOutput {
        status: Some(0),
        stdout: format!("set {iface} IPv6 default route via {gateway} via rtnetlink"),
        stderr: String::new(),
    })
}

fn open_rtnetlink_socket() -> std::result::Result<RawFd, String> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed to open rtnetlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

unsafe fn send_replace_default_route(
    fd: RawFd,
    family: u8,
    ifindex: u32,
    gateway: &[u8],
    rtm_flags: u32,
) -> std::result::Result<(), String> {
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let rt_len = std::mem::size_of::<RtMsg>();
    let mut request = Vec::with_capacity(header_len + rt_len + 48);
    append_struct(
        &mut request,
        &NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: libc::RTM_NEWROUTE,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            nlmsg_seq: 4,
            nlmsg_pid: 0,
        },
    );
    append_struct(
        &mut request,
        &RtMsg {
            rtm_family: family,
            rtm_dst_len: 0,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: RT_TABLE_MAIN,
            rtm_protocol: RTPROT_STATIC,
            rtm_scope: RT_SCOPE_UNIVERSE,
            rtm_type: RTN_UNICAST,
            rtm_flags,
        },
    );
    append_rt_attr(&mut request, RTA_GATEWAY, gateway);
    append_rt_attr(&mut request, RTA_OIF, &ifindex.to_ne_bytes());
    let header_ptr = request.as_mut_ptr() as *mut NlMsgHdr;
    unsafe {
        (*header_ptr).nlmsg_len = request.len() as u32;
    }
    send_and_ack(fd, "RTM_NEWROUTE", &request)
}

fn send_and_ack(fd: RawFd, op: &str, request: &[u8]) -> std::result::Result<(), String> {
    let written = unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) };
    if written < 0 {
        return Err(format!(
            "failed to send {op}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if written as usize != request.len() {
        return Err(format!(
            "short {op} write: wrote {written}, expected {}",
            request.len()
        ));
    }
    let mut response = [0_u8; 4096];
    let read = unsafe { libc::recv(fd, response.as_mut_ptr().cast(), response.len(), 0) };
    if read < 0 {
        return Err(format!(
            "failed to read {op} ACK: {}",
            std::io::Error::last_os_error()
        ));
    }
    parse_netlink_ack_for(op, &response[..read as usize])
}

pub unsafe fn send_setaddr6(
    fd: RawFd,
    ifindex: u32,
    address: std::net::Ipv6Addr,
) -> std::result::Result<(), String> {
    unsafe { send_setaddr6_with_prefix(fd, ifindex, address, 64, true) }
}

unsafe fn send_setaddr6_with_prefix(
    fd: RawFd,
    ifindex: u32,
    address: std::net::Ipv6Addr,
    prefix: u8,
    nodad: bool,
) -> std::result::Result<(), String> {
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let info_len = std::mem::size_of::<IfAddrMsg>();
    let mut request = Vec::with_capacity(header_len + info_len + 48);
    append_struct(
        &mut request,
        &NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: libc::RTM_NEWADDR,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            nlmsg_seq: 3,
            nlmsg_pid: 0,
        },
    );
    let scope = if address.is_unicast_link_local() {
        libc::RT_SCOPE_LINK as u8
    } else {
        RT_SCOPE_UNIVERSE
    };
    append_struct(
        &mut request,
        &IfAddrMsg {
            ifa_family: libc::AF_INET6 as u8,
            ifa_prefixlen: prefix,
            // Retain IFA_F_NODAD for deterministic link-local addresses so USB/Wi-Fi
            // drivers that stall DAD still keep a usable scoped address.
            ifa_flags: if nodad { libc::IFA_F_NODAD as u8 } else { 0 },
            ifa_scope: scope,
            ifa_index: ifindex,
        },
    );
    let bytes = address.octets();
    append_rt_attr(&mut request, IFA_ADDRESS, &bytes);
    append_rt_attr(&mut request, IFA_LOCAL, &bytes);
    let header_ptr = request.as_mut_ptr() as *mut NlMsgHdr;
    unsafe {
        (*header_ptr).nlmsg_len = request.len() as u32;
    }
    send_and_ack(fd, "IPv6 RTM_NEWADDR", &request)
}

pub unsafe fn send_setaddr(
    fd: RawFd,
    ifindex: u32,
    address: std::net::Ipv4Addr,
    prefix: u8,
) -> std::result::Result<(), String> {
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let info_len = std::mem::size_of::<IfAddrMsg>();
    let mut request = Vec::with_capacity(header_len + info_len + 16);
    let header = NlMsgHdr {
        nlmsg_len: 0,
        nlmsg_type: libc::RTM_NEWADDR,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        nlmsg_seq: 2,
        nlmsg_pid: 0,
    };
    let info = IfAddrMsg {
        ifa_family: libc::AF_INET as u8,
        ifa_prefixlen: prefix,
        ifa_flags: 0,
        ifa_scope: 0,
        ifa_index: ifindex,
    };
    append_struct(&mut request, &header);
    append_struct(&mut request, &info);
    let bytes = address.octets();
    append_rt_attr(&mut request, IFA_ADDRESS, &bytes);
    append_rt_attr(&mut request, IFA_LOCAL, &bytes);
    let ip = u32::from_be_bytes(bytes);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    if prefix < 31 {
        append_rt_attr(
            &mut request,
            IFA_BROADCAST,
            &((ip & mask) | !mask).to_be_bytes(),
        );
    }
    let message_len = request.len() as u32;
    let header_ptr = request.as_mut_ptr() as *mut NlMsgHdr;
    unsafe {
        (*header_ptr).nlmsg_len = message_len;
    }

    send_and_ack(fd, "RTM_NEWADDR", &request)
}

pub fn append_rt_attr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let raw_len = std::mem::size_of::<RtAttrHdr>() + payload.len();
    let aligned_len = (raw_len + 3) & !3;
    let header = RtAttrHdr {
        rta_len: raw_len as u16,
        rta_type: attr_type,
    };
    append_struct(out, &header);
    out.extend_from_slice(payload);
    out.resize(out.len() + aligned_len - raw_len, 0);
}

pub unsafe fn send_setlink_state(fd: RawFd, ifindex: i32, up: bool) -> std::result::Result<(), String> {
    let header_len = std::mem::size_of::<NlMsgHdr>();
    let info_len = std::mem::size_of::<IfInfoMsg>();
    let msg_len = header_len + info_len;
    let header = NlMsgHdr {
        nlmsg_len: msg_len as u32,
        nlmsg_type: libc::RTM_NEWLINK,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };
    let mut info: IfInfoMsg = unsafe { std::mem::zeroed() };
    info.ifi_family = libc::AF_UNSPEC as u8;
    info.ifi_index = ifindex;
    info.ifi_flags = if up { IFF_UP } else { 0 };
    info.ifi_change = IFF_UP;
    let mut request = Vec::with_capacity(msg_len);
    append_struct(&mut request, &header);
    append_struct(&mut request, &info);

    let written = unsafe {
        libc::send(
            fd,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if written < 0 {
        return Err(format!(
            "failed to send RTM_NEWLINK: {}",
            std::io::Error::last_os_error()
        ));
    }
    if written as usize != request.len() {
        return Err(format!(
            "short RTM_NEWLINK write: wrote {written}, expected {}",
            request.len()
        ));
    }

    let mut response = [0u8; 4096];
    let read = unsafe {
        libc::recv(
            fd,
            response.as_mut_ptr() as *mut libc::c_void,
            response.len(),
            0,
        )
    };
    if read < 0 {
        return Err(format!(
            "failed to read RTM_NEWLINK ACK: {}",
            std::io::Error::last_os_error()
        ));
    }
    parse_netlink_ack(&response[..read as usize])
}

pub fn append_struct<T>(out: &mut Vec<u8>, value: &T) {
    let bytes = unsafe {
        std::slice::from_raw_parts(value as *const T as *const u8, std::mem::size_of::<T>())
    };
    out.extend_from_slice(bytes);
}

pub fn parse_netlink_ack(response: &[u8]) -> std::result::Result<(), String> {
    parse_netlink_ack_for("RTM_NEWLINK", response)
}

pub fn parse_netlink_ack_for(op: &str, response: &[u8]) -> std::result::Result<(), String> {
    if response.len() < std::mem::size_of::<NlMsgHdr>() {
        return Err("short netlink ACK".to_string());
    }
    let header = unsafe { std::ptr::read_unaligned(response.as_ptr() as *const NlMsgHdr) };
    if header.nlmsg_type != NLMSG_ERROR {
        return Ok(());
    }
    if response.len() < std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<NlMsgErr>() {
        return Err("short netlink error ACK".to_string());
    }
    let err_offset = std::mem::size_of::<NlMsgHdr>();
    let error = unsafe { std::ptr::read_unaligned(response[err_offset..].as_ptr() as *const i32) };
    if error == 0 {
        Ok(())
    } else {
        let errno = -error;
        Err(format!(
            "{op} failed: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    }
}

pub fn ifindex(iface: &str) -> Result<u32> {
    let iface_c = std::ffi::CString::new(iface.as_bytes())
        .map_err(|_| anyhow::anyhow!("interface name contains NUL byte: {iface:?}"))?;
    let ifindex = unsafe { libc::if_nametoindex(iface_c.as_ptr()) };
    if ifindex == 0 {
        bail!(
            "if_nametoindex({iface}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(ifindex)
}

pub fn ifname_from_ifindex(ifindex: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    cstr.to_str().ok().map(ToString::to_string)
}

pub fn iface_mac(iface: &str) -> Result<[u8; 6]> {
    let iface_c = std::ffi::CString::new(iface.as_bytes())
        .map_err(|_| anyhow::anyhow!("interface name contains NUL byte: {iface:?}"))?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open ioctl socket");
    }
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    let name_bytes = iface_c.as_bytes_with_nul();
    if name_bytes.len() > request.ifr_name.len() {
        unsafe {
            libc::close(fd);
        }
        bail!("interface name too long: {iface}");
    }
    for (idx, byte) in name_bytes.iter().enumerate() {
        request.ifr_name[idx] = *byte as libc::c_char;
    }
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as libc::Ioctl, &mut request) };
    let error = std::io::Error::last_os_error();
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return Err(error).with_context(|| format!("failed to read hardware address for {iface}"));
    }
    let mut out = [0_u8; 6];
    unsafe {
        let data = request.ifr_ifru.ifru_hwaddr.sa_data;
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = data[idx] as u8;
        }
    }
    Ok(out)
}

pub fn parse_mac(value: Option<&str>) -> Option<[u8; 6]> {
    let value = value?;
    let compact = value.replace([':', '-'], "");
    if compact.len() != 12 {
        return None;
    }
    let mut out = [0_u8; 6];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&compact[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn run_command(program: &str, args: &[&str]) -> Value {
    // Deliberately retained as a structured compatibility response for old
    // methods, but never executes a host command. Wi-Fi state is owned by
    // nl80211/rtnetlink; wpa_supplicant is the only permitted child process.
    json!({
        "program": program,
        "args": args,
        "ok": false,
        "error": "host command execution is disabled; use nl80211/rtnetlink",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtmsg_size_matches_linux_abi() {
        assert_eq!(std::mem::size_of::<RtMsg>(), 12);
    }

    #[test]
    fn stable_link_local_derivations_are_valid() {
        let id_ll = link_local_from_device_id(&[0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0xff])
            .unwrap();
        assert_eq!(id_ll.to_string(), "fe80::aabb:ccdd:1122:3344");
        assert!(id_ll.is_unicast_link_local());

        let zero_ll = link_local_from_device_id(&[0; 16]).unwrap();
        assert_eq!(zero_ll.to_string(), "fe80::1");

        assert!(link_local_from_device_id(&[1, 2, 3]).is_none());

        assert_eq!(
            link_local_from_host_index(4).unwrap().to_string(),
            "fe80::4"
        );
        assert_eq!(
            link_local_from_host_index(17).unwrap().to_string(),
            "fe80::11"
        );
        assert!(link_local_from_host_index(0).is_none());
    }

    #[test]
    fn netlink_ack_reports_operation_name() {
        let mut buf = Vec::new();
        append_struct(
            &mut buf,
            &NlMsgHdr {
                nlmsg_len: 36,
                nlmsg_type: NLMSG_ERROR,
                nlmsg_flags: 0,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            },
        );
        append_struct(
            &mut buf,
            &NlMsgErr {
                error: -libc::EPERM,
                msg: NlMsgHdr {
                    nlmsg_len: 16,
                    nlmsg_type: libc::RTM_NEWROUTE,
                    nlmsg_flags: 0,
                    nlmsg_seq: 1,
                    nlmsg_pid: 0,
                },
            },
        );
        let err = parse_netlink_ack_for("RTM_NEWROUTE", &buf).unwrap_err();
        assert!(err.starts_with("RTM_NEWROUTE failed:"), "{err}");
    }

    #[test]
    fn parses_if_inet6_ready_global_addresses() {
        let ll_only = "\
00000000000000000000000000000001 01 80 10 80       lo\n\
fe80000000000000528492fffe151e95 02 40 20 82    wlan0\n";
        assert!(!parse_if_inet6_has_ready_global(ll_only, "wlan0"));

        let tentative = "\
2600170054311000528492fffe151e95 02 40 00 40    wlan0\n";
        assert!(!parse_if_inet6_has_ready_global(tentative, "wlan0"));

        let deprecated = "\
2600170054311000528492fffe151e95 02 40 00 20    wlan0\n";
        assert!(!parse_if_inet6_has_ready_global(deprecated, "wlan0"));

        let other_iface = "\
2600170054311000528492fffe151e95 03 40 00 00     eth0\n";
        assert!(!parse_if_inet6_has_ready_global(other_iface, "wlan0"));

        let ready = "\
fe80000000000000528492fffe151e95 02 40 20 82    wlan0\n\
2600170054311000528492fffe151e95 02 40 00 00    wlan0\n";
        assert!(parse_if_inet6_has_ready_global(ready, "wlan0"));
    }

    #[test]
    fn parses_ipv6_route_default_entries() {
        let no_default = "\
fdb85c955020b2ce0000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 004c0001    wlan0\n\
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000002 00000000 00000001    wlan0\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n";
        assert!(!parse_ipv6_route_has_default(no_default, "wlan0"));
        assert!(!parse_ipv6_route_has_default(no_default, "lo"));

        let with_default = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000004ae2adfffe8a1c21 00000400 00000009 00000000 00450003    wlan0\n";
        assert!(parse_ipv6_route_has_default(with_default, "wlan0"));
        assert!(!parse_ipv6_route_has_default(with_default, "eth0"));
    }

    #[test]
    fn builds_router_solicitation_with_and_without_sllao() {
        assert_eq!(
            build_router_solicitation_packet(None),
            vec![133, 0, 0, 0, 0, 0, 0, 0]
        );
        let mac = [0x50, 0x84, 0x92, 0x15, 0x1e, 0x95];
        assert_eq!(
            build_router_solicitation_packet(Some(mac)),
            vec![133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0x50, 0x84, 0x92, 0x15, 0x1e, 0x95]
        );
    }
}
