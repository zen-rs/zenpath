//! Linux `IPPROTO_MPTCP` (kernel 5.6+) client socket and listener helpers.
//!
//! Creates standard kernel file descriptors (`socket2::Socket` and
//! `std::net::TcpListener`) so completion runtimes (`compio` / `io_uring`) and
//! readiness runtimes (`tokio` / `async-net`) drive MPTCP natively without
//! losing zero-copy, multishot receive, or registered-buffer capabilities.

use std::{
    io,
    net::{SocketAddr, TcpListener},
};

use socket2::{Domain, Protocol, Socket, Type};

use super::MptcpPolicy;

/// Linux UAPI `IPPROTO_MPTCP` (`include/uapi/linux/in.h`).
pub const IPPROTO_MPTCP: i32 = 262;

/// Outcome of creating a Linux TCP/MPTCP socket.
#[derive(Debug)]
pub struct CreatedSocket {
    /// Non-blocking stream socket ready to connect or adopt into an async runtime.
    pub socket: Socket,
    /// `true` if the socket was created with `IPPROTO_MPTCP`, `false` if standard TCP was used.
    pub mptcp: bool,
}

/// Outcome of starting a non-blocking Linux TCP/MPTCP `connect(2)`.
#[derive(Debug)]
pub struct ConnectingSocket {
    /// Non-blocking `std::net::TcpStream` whose connect has completed or is in
    /// progress (`EINPROGRESS`); register for writability and check `take_error`.
    pub stream: std::net::TcpStream,
    /// `true` if the socket was created with `IPPROTO_MPTCP`, `false` if standard TCP was used.
    pub mptcp: bool,
}

/// Outcome of binding a Linux TCP/MPTCP listener.
#[derive(Debug)]
pub struct BoundListener {
    /// Bound, listening `std::net::TcpListener` ready for `FromStd::tcp_listener`
    /// or `tokio::net::TcpListener::from_std`.
    pub listener: TcpListener,
    /// `true` if the listener was bound with `IPPROTO_MPTCP`, `false` if standard TCP was used.
    pub mptcp: bool,
}

/// Returns `true` when this Linux kernel accepts `socket(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)`.
#[must_use]
pub fn is_supported() -> bool {
    Socket::new(
        Domain::IPV4,
        Type::STREAM,
        Some(Protocol::from(IPPROTO_MPTCP)),
    )
    .is_ok()
}

/// Creates a non-blocking stream socket for `domain` honoring `policy`.
///
/// When `policy` is [`MptcpPolicy::Preferred`], kernel errors indicating MPTCP
/// is unavailable (`EPROTONOSUPPORT`, `ENOPROTOOPT`, `EAFNOSUPPORT`, `EPROTOTYPE`)
/// fall back to `IPPROTO_TCP`. [`MptcpPolicy::Required`] propagates those errors.
///
/// # Errors
///
/// Fails if the socket cannot be created or switched to non-blocking mode.
pub fn create_socket(domain: Domain, policy: MptcpPolicy) -> io::Result<CreatedSocket> {
    let (socket, mptcp) = create_raw_socket(domain, policy)?;
    socket.set_nonblocking(true)?;
    Ok(CreatedSocket { socket, mptcp })
}

/// Creates a non-blocking stream socket honoring `policy` and initiates a
/// non-blocking `connect(2)` to `addr`.
///
/// Treats `EINPROGRESS` and `WouldBlock` as expected in-progress outcomes and
/// returns the [`std::net::TcpStream`] ready to adopt into readiness reactors
/// such as `async-io` (`Async::new_nonblocking`) or `mio`.
///
/// # Errors
///
/// Fails if socket creation fails, `policy` is [`MptcpPolicy::Required`] on a
/// kernel without MPTCP support, or `connect(2)` fails immediately.
pub fn connect_nonblocking(addr: SocketAddr, policy: MptcpPolicy) -> io::Result<ConnectingSocket> {
    let created = create_socket(Domain::for_address(addr), policy)?;
    match created.socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(error) => return Err(error),
    }
    Ok(ConnectingSocket {
        stream: created.socket.into(),
        mptcp: created.mptcp,
    })
}

/// Creates, configures, binds, and listens on `addr` honoring `policy`.
///
/// Sets `SO_REUSEADDR`, optionally sets `SO_REUSEPORT` (for thread-per-core
/// servers), and disables `IPV6_V6ONLY` when binding `[::]` so dual-stack
/// listeners accept both IPv4 and IPv6 clients.
///
/// # Errors
///
/// Fails if socket creation, configuration, binding, or `listen` fails.
pub fn bind_listener(
    addr: SocketAddr,
    backlog: i32,
    reuse_port: bool,
    policy: MptcpPolicy,
) -> io::Result<BoundListener> {
    let domain = Domain::for_address(addr);
    let (socket, mptcp) = create_raw_socket(domain, policy)?;
    socket.set_reuse_address(true)?;
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    socket.set_nonblocking(true)?;
    Ok(BoundListener {
        listener: socket.into(),
        mptcp,
    })
}

fn create_raw_socket(domain: Domain, policy: MptcpPolicy) -> io::Result<(Socket, bool)> {
    if !policy.is_enabled() {
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        return Ok((socket, false));
    }
    match Socket::new(domain, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
        Ok(socket) => Ok((socket, true)),
        Err(error) if !policy.is_required() && is_mptcp_unsupported(&error) => {
            tracing::debug!(%error, "IPPROTO_MPTCP unavailable; falling back to IPPROTO_TCP");
            let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            Ok((socket, false))
        }
        Err(error) => Err(error),
    }
}

fn is_mptcp_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPROTONOSUPPORT | libc::ENOPROTOOPT | libc::EAFNOSUPPORT | libc::EPROTOTYPE)
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;
    use crate::MultipathService;

    #[test]
    fn preferred_mptcp_listener_and_client_exchange_data() {
        let policy = MptcpPolicy::Preferred(MultipathService::Handover);
        let bound = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false, policy).unwrap();
        let addr = bound.listener.local_addr().unwrap();
        let supported = is_supported();
        assert_eq!(bound.mptcp, supported);

        let payload = "你好こんにちは안녕하세요".as_bytes();
        let expected_len = payload.len();
        bound.listener.set_nonblocking(false).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = bound.listener.accept().unwrap();
            let mut buf = vec![0u8; expected_len];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let created = create_socket(Domain::IPV4, policy).unwrap();
        assert_eq!(created.mptcp, supported);
        created.socket.set_nonblocking(false).unwrap();
        created.socket.connect(&addr.into()).unwrap();
        let mut client: std::net::TcpStream = created.socket.into();
        client.write_all(payload).unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, payload);
        server.join().unwrap();
    }

    #[test]
    fn connect_nonblocking_reaches_mptcp_listener() {
        let policy = MptcpPolicy::Preferred(MultipathService::Handover);
        let bound = bind_listener("127.0.0.1:0".parse().unwrap(), 16, false, policy).unwrap();
        let addr = bound.listener.local_addr().unwrap();
        let payload = "你好こんにちは안녕하세요".as_bytes();
        let expected_len = payload.len();
        bound.listener.set_nonblocking(false).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = bound.listener.accept().unwrap();
            let mut buf = vec![0u8; expected_len];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&buf).unwrap();
        });

        let connecting = connect_nonblocking(addr, policy).unwrap();
        assert_eq!(connecting.mptcp, is_supported());
        let mut client = connecting.stream;
        client.set_nonblocking(false).unwrap();
        // Wait for connection completion via SO_ERROR / peer_addr before I/O.
        while client.peer_addr().is_err() {
            std::thread::yield_now();
        }
        assert!(client.take_error().unwrap().is_none());
        client.write_all(payload).unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, payload);
        server.join().unwrap();
    }
}
