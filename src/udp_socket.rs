//! UDP listener socket that preserves the packet's local destination IP on replies.
//!
//! On multi-homed hosts — notably Linux hosts with IPv6 privacy extensions
//! (`use_tempaddr=2`, where a wildcard `[::]` socket receives packets on a stable
//! EUI-64 address while the kernel's default egress route selects an ephemeral
//! temporary address) — plain `recv_from` / `send_to` replies with the wrong source
//! IP. Stateful firewalls and NATs along the path drop those replies, preventing
//! UDP registration and signalling from completing.
//!
//! On Unix we enable `IPV6_RECVPKTINFO` / `IP_PKTINFO` and use `recvmsg` / `sendmsg`
//! so every reply (and every later server-initiated signalling datagram to that peer)
//! leaves with the same local IP the peer addressed. Non-Unix platforms fall back to
//! standard `recv_from` / `send_to`.

use hbb_common::{bytes::BytesMut, log, protobuf::Message, ResultType};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Local interface address on which a UDP datagram arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalAddrInfo {
    pub(crate) ip: IpAddr,
    pub(crate) ifindex: u32,
}

#[inline]
fn ipv6_to_ipv4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    if octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
        Some(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
    } else {
        None
    }
}

#[inline]
fn is_valid_local_source(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

#[inline]
fn is_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(unix)]
mod imp {
    use super::*;
    use hbb_common::{
        anyhow::anyhow,
        libc,
        tokio::{io::Interest, net::UdpSocket},
    };
    use std::{
        io, mem,
        net::{SocketAddrV4, SocketAddrV6},
        os::unix::io::{AsRawFd, FromRawFd, RawFd},
        ptr,
    };

    const MAX_UDP_PACKET_SIZE: usize = 65_535;

    // 8-byte aligned control buffer large enough for both IPV6_PKTINFO and IP_PKTINFO.
    #[repr(C)]
    struct ControlBuf([u64; 16]);

    impl ControlBuf {
        fn zeroed() -> Self {
            Self([0u64; 16])
        }

        fn as_mut_ptr(&mut self) -> *mut libc::c_void {
            self.0.as_mut_ptr().cast()
        }

        fn len(&self) -> usize {
            mem::size_of_val(&self.0)
        }
    }

    pub(crate) struct UdpServerSocket {
        inner: UdpSocket,
        is_v6: bool,
        bound_unspecified: bool,
        recv_buf: Vec<u8>,
    }

    fn set_sockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&val as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn socket_addr_to_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                (storage, mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            SocketAddr::V6(v6) => {
                let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                (storage, mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    }

    fn storage_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn parse_pktinfo(msg: &libc::msghdr) -> Option<LocalAddrInfo> {
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { ptr::read_unaligned(cmsg) };
            let data = unsafe { libc::CMSG_DATA(cmsg) };
            if hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == libc::IPV6_PKTINFO {
                let needed = unsafe { libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as _) };
                if (hdr.cmsg_len as usize) >= (needed as usize) {
                    let info = unsafe { ptr::read_unaligned(data.cast::<libc::in6_pktinfo>()) };
                    let ip6 = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    let ip = match ipv6_to_ipv4_mapped(ip6) {
                        Some(v4) => IpAddr::V4(v4),
                        None => IpAddr::V6(ip6),
                    };
                    if is_valid_local_source(ip) {
                        return Some(LocalAddrInfo {
                            ip,
                            ifindex: info.ipi6_ifindex as u32,
                        });
                    }
                }
            }
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
            if hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == libc::IP_PKTINFO {
                let needed = unsafe { libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as _) };
                if (hdr.cmsg_len as usize) >= (needed as usize) {
                    let info = unsafe { ptr::read_unaligned(data.cast::<libc::in_pktinfo>()) };
                    let ip = IpAddr::V4(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()));
                    if is_valid_local_source(ip) {
                        return Some(LocalAddrInfo {
                            ip,
                            ifindex: info.ipi_ifindex as u32,
                        });
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
        }
        None
    }

    fn normalize_target(is_v6: bool, target: SocketAddr) -> SocketAddr {
        if is_v6 {
            match target {
                SocketAddr::V4(v4) => {
                    SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
                }
                v6 => v6,
            }
        } else {
            target
        }
    }

    fn recvmsg_once(
        fd: RawFd,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<LocalAddrInfo>)> {
        let mut src_storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cbuf = ControlBuf::zeroed();
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr();
        msg.msg_controllen = cbuf.len() as _;

        loop {
            let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let addr = storage_to_socket_addr(&src_storage)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unsupported peer sockaddr"))?;
            let local = parse_pktinfo(&msg);
            return Ok((n as usize, addr, local));
        }
    }

    fn sendmsg_with_pktinfo_once(
        fd: RawFd,
        is_v6: bool,
        payload: &[u8],
        target: SocketAddr,
        local: LocalAddrInfo,
    ) -> io::Result<usize> {
        let target = normalize_target(is_v6, target);
        let (mut dst_storage, dst_len) = socket_addr_to_storage(target);
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        let mut cbuf = ControlBuf::zeroed();
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut dst_storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = dst_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        let target_is_v4_or_mapped = match target {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) => ipv6_to_ipv4_mapped(*v6.ip()).is_some(),
        };
        let local_v4 = match local.ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => ipv6_to_ipv4_mapped(v6),
        };

        if target_is_v4_or_mapped {
            #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
            if let Some(v4) = local_v4 {
                let space = unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in_pktinfo>() as _) };
                msg.msg_control = cbuf.as_mut_ptr();
                msg.msg_controllen = space as _;
                let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
                if !cmsg.is_null() {
                    let mut pktinfo: libc::in_pktinfo = unsafe { mem::zeroed() };
                    pktinfo.ipi_ifindex = 0;
                    pktinfo.ipi_spec_dst = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    };
                    unsafe {
                        (*cmsg).cmsg_level = libc::IPPROTO_IP;
                        (*cmsg).cmsg_type = libc::IP_PKTINFO;
                        (*cmsg).cmsg_len =
                            libc::CMSG_LEN(mem::size_of::<libc::in_pktinfo>() as _) as _;
                        ptr::write_unaligned(
                            libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(),
                            pktinfo,
                        );
                    }
                }
            }
        } else if is_v6 {
            if let IpAddr::V6(v6) = local.ip {
                if ipv6_to_ipv4_mapped(v6).is_none() {
                    let space =
                        unsafe { libc::CMSG_SPACE(mem::size_of::<libc::in6_pktinfo>() as _) };
                    msg.msg_control = cbuf.as_mut_ptr();
                    msg.msg_controllen = space as _;
                    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
                    if !cmsg.is_null() {
                        let pktinfo = libc::in6_pktinfo {
                            ipi6_addr: libc::in6_addr {
                                s6_addr: v6.octets(),
                            },
                            // Only scope link-local addresses to an interface; global
                            // unicast lets the kernel choose the egress route while still
                            // enforcing the source address.
                            ipi6_ifindex: if is_unicast_link_local(v6) {
                                local.ifindex as _
                            } else {
                                0
                            },
                        };
                        unsafe {
                            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                            (*cmsg).cmsg_len =
                                libc::CMSG_LEN(mem::size_of::<libc::in6_pktinfo>() as _) as _;
                            ptr::write_unaligned(
                                libc::CMSG_DATA(cmsg).cast::<libc::in6_pktinfo>(),
                                pktinfo,
                            );
                        }
                    }
                }
            }
        }

        loop {
            let n = unsafe { libc::sendmsg(fd, &msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn should_fallback_without_pktinfo(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EADDRNOTAVAIL) | Some(libc::EINVAL) | Some(libc::ENETUNREACH)
        )
    }

    impl UdpServerSocket {
        pub(crate) async fn bind(
            addr: SocketAddr,
            reuse: bool,
            buf_size: usize,
        ) -> ResultType<Self> {
            let domain = if addr.is_ipv6() {
                libc::AF_INET6
            } else {
                libc::AF_INET
            };
            let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
            if fd < 0 {
                return Err(anyhow!(io::Error::last_os_error()));
            }
            // Wrap immediately so any error below closes the descriptor cleanly.
            let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
            let raw = std_sock.as_raw_fd();

            if reuse {
                #[cfg(not(target_os = "illumos"))]
                let _ = set_sockopt_int(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
                let _ = set_sockopt_int(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
            }
            std_sock.set_nonblocking(true)?;
            if buf_size > 0 {
                let _ = set_sockopt_int(raw, libc::SOL_SOCKET, libc::SO_RCVBUF, buf_size as _);
            }

            if addr.is_ipv6() && addr.ip().is_unspecified() {
                let _ = set_sockopt_int(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
            }

            if addr.is_ipv6() {
                if let Err(err) =
                    set_sockopt_int(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)
                {
                    log::warn!("Failed to enable IPV6_RECVPKTINFO on {}: {}", addr, err);
                }
                // On Linux dual-stack sockets, also request IP_PKTINFO for IPv4-mapped peers.
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if addr.ip().is_unspecified() {
                    let _ = set_sockopt_int(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, 1);
                }
            } else {
                #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
                if let Err(err) = set_sockopt_int(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, 1) {
                    log::warn!("Failed to enable IP_PKTINFO on {}: {}", addr, err);
                }
            }

            let (storage, len) = socket_addr_to_storage(addr);
            let rc = unsafe { libc::bind(raw, (&storage as *const libc::sockaddr_storage).cast(), len) };
            if rc < 0 {
                return Err(anyhow!(io::Error::last_os_error()));
            }

            let inner = UdpSocket::from_std(std_sock)?;
            Ok(Self {
                inner,
                is_v6: addr.is_ipv6(),
                bound_unspecified: addr.ip().is_unspecified(),
                recv_buf: vec![0u8; MAX_UDP_PACKET_SIZE],
            })
        }

        pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
            self.inner.local_addr().ok()
        }

        pub(crate) async fn recv(&mut self) -> ResultType<(BytesMut, SocketAddr, Option<LocalAddrInfo>)> {
            let fd = self.inner.as_raw_fd();
            loop {
                self.inner.readable().await?;
                match self
                    .inner
                    .try_io(Interest::READABLE, || recvmsg_once(fd, &mut self.recv_buf))
                {
                    Ok((n, addr, local)) => {
                        return Ok((BytesMut::from(&self.recv_buf[..n]), addr, local));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(anyhow!(e)),
                }
            }
        }

        pub(crate) async fn send(
            &mut self,
            msg: &impl Message,
            target: SocketAddr,
            local: Option<LocalAddrInfo>,
        ) -> ResultType<()> {
            let payload = msg.write_to_bytes()?;
            self.send_bytes(&payload, target, local).await
        }

        pub(crate) async fn send_bytes(
            &self,
            payload: &[u8],
            target: SocketAddr,
            local: Option<LocalAddrInfo>,
        ) -> ResultType<()> {
            if self.bound_unspecified {
                if let Some(local) = local.filter(|l| is_valid_local_source(l.ip)) {
                    let fd = self.inner.as_raw_fd();
                    loop {
                        self.inner.writable().await?;
                        match self.inner.try_io(Interest::WRITABLE, || {
                            sendmsg_with_pktinfo_once(fd, self.is_v6, payload, target, local)
                        }) {
                            Ok(_) => return Ok(()),
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            Err(e) if should_fallback_without_pktinfo(&e) => {
                                // A cached local IP can disappear when a dynamic ISP prefix
                                // rotates; fall back to kernel source selection instead of
                                // tearing down the UDP listener.
                                log::debug!(
                                    "UDP sendmsg with local {:?} to {} failed ({}), retrying without pktinfo",
                                    local.ip,
                                    target,
                                    e
                                );
                                break;
                            }
                            Err(e) => return Err(anyhow!(e)),
                        }
                    }
                }
            }
            let target = normalize_target(self.is_v6, target);
            self.inner.send_to(payload, target).await?;
            Ok(())
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::*;
    use hbb_common::{anyhow::anyhow, udp::FramedSocket};

    pub(crate) struct UdpServerSocket {
        inner: FramedSocket,
    }

    impl UdpServerSocket {
        pub(crate) async fn bind(
            addr: SocketAddr,
            reuse: bool,
            buf_size: usize,
        ) -> ResultType<Self> {
            let inner = FramedSocket::new_reuse(&addr, reuse, buf_size).await?;
            Ok(Self { inner })
        }

        pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
            self.inner.local_addr()
        }

        pub(crate) async fn recv(&mut self) -> ResultType<(BytesMut, SocketAddr, Option<LocalAddrInfo>)> {
            match self.inner.next().await {
                Some(Ok((bytes, addr))) => Ok((bytes, addr.into(), None)),
                Some(Err(err)) => Err(err),
                None => Err(anyhow!("UDP socket stream ended")),
            }
        }

        pub(crate) async fn send(
            &mut self,
            msg: &impl Message,
            target: SocketAddr,
            _local: Option<LocalAddrInfo>,
        ) -> ResultType<()> {
            self.inner.send(msg, target).await
        }
    }
}

pub(crate) use imp::UdpServerSocket;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use hbb_common::tokio::{self, net::UdpSocket};

    /// On Linux, a wildcard `[::]` dual-stack socket receiving a packet addressed to
    /// `127.0.0.2` would normally reply from `127.0.0.1` (the route's preferred source).
    /// With PKTINFO enabled, the reply must carry `127.0.0.2` as its source IP.
    #[tokio::test]
    async fn dual_stack_reply_preserves_destination_ip() {
        let mut server = UdpServerSocket::bind(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            true,
            0,
        )
        .await
        .unwrap();
        let port = server.local_addr().unwrap().port();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port);
        client.send_to(b"hello-v4", dst).await.unwrap();

        let (bytes, peer, local) = server.recv().await.unwrap();
        assert_eq!(&bytes[..], b"hello-v4");
        assert_eq!(
            local.map(|l| l.ip),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
        );

        server.send_bytes(b"reply-v4", peer, local).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, reply_src) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply-v4");
        assert_eq!(reply_src.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        assert_eq!(reply_src.port(), port);
    }

    #[tokio::test]
    async fn ipv4_reply_preserves_destination_ip() {
        let mut server = UdpServerSocket::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            true,
            0,
        )
        .await
        .unwrap();
        let port = server.local_addr().unwrap().port();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port);
        client.send_to(b"ping", dst).await.unwrap();

        let (bytes, peer, local) = server.recv().await.unwrap();
        assert_eq!(&bytes[..], b"ping");
        assert_eq!(
            local.map(|l| l.ip),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
        );

        server.send_bytes(b"pong", peer, local).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, reply_src) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(reply_src.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    }

    #[tokio::test]
    async fn ipv6_reply_preserves_destination_ip() {
        let mut server = UdpServerSocket::bind(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            true,
            0,
        )
        .await
        .unwrap();
        let port = server.local_addr().unwrap().port();

        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let dst = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        client.send_to(b"v6-ping", dst).await.unwrap();

        let (bytes, peer, local) = server.recv().await.unwrap();
        assert_eq!(&bytes[..], b"v6-ping");
        assert_eq!(local.map(|l| l.ip), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        server.send_bytes(b"v6-pong", peer, local).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, reply_src) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"v6-pong");
        assert_eq!(reply_src.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    #[tokio::test]
    async fn stale_local_ip_falls_back_cleanly() {
        let server = UdpServerSocket::bind(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            true,
            0,
        )
        .await
        .unwrap();
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        // An IP not assigned to any interface (simulating a vanished dynamic IPv6 prefix).
        let stale = Some(LocalAddrInfo {
            ip: "2001:db8::dead:beef".parse().unwrap(),
            ifindex: 0,
        });
        server
            .send_bytes(b"fallback", client_addr, stale)
            .await
            .unwrap();

        let mut buf = [0u8; 64];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"fallback");
    }
}
