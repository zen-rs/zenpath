//! Apple `Network.framework` `nw_connection_t` completion-first async stream
//! (iOS & macOS).
//!
//! - Owned-buffer writes transfer `B: IoBuf + Send + 'static` zero-copy into
//!   `dispatch_data_create` with a completion destructor block, returning `B`
//!   once `Network.framework` finishes transmitting and releases the data.
//! - Owned-buffer reads receive owned chunks via `nw_connection_receive` and
//!   expose both zero-copy [`NwConnection::recv_chunk`] (`Bytes`) and
//!   [`compio_buf::IoBufMut`] reads.
//! - Splitting via [`NwConnection::split`] yields independent [`NwReadHalf`]
//!   and [`NwWriteHalf`] for full-duplex protocols (HTTP/2, `WebSockets`).

#![allow(unsafe_code)]

use std::{
    ffi::{CString, c_char, c_void},
    fmt, io,
    net::SocketAddr,
    ptr,
    sync::{Arc, Mutex},
};

use block2::{RcBlock, StackBlock};
use bytes::Bytes;
use compio_buf::{BufResult, IoBuf, IoBufExt as _, IoBufMut, IoBufMutExt as _};
use futures_channel::oneshot;

use super::MultipathService;
use crate::Error;

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    static _nw_parameters_configure_protocol_default_configuration: *const c_void;
    static _nw_parameters_configure_protocol_disable: *const c_void;
    static _nw_content_context_default_message: *mut c_void;
    static _nw_content_context_final_send: *mut c_void;

    fn nw_parameters_create_secure_tcp(
        configure_tls: *const c_void,
        configure_tcp: *const c_void,
    ) -> *mut c_void;
    fn nw_parameters_set_multipath_service(parameters: *mut c_void, multipath_service: i32);
    fn nw_tcp_options_set_no_delay(options: *mut c_void, no_delay: bool);

    fn nw_endpoint_create_host(hostname: *const c_char, port: *const c_char) -> *mut c_void;

    fn nw_connection_create(endpoint: *mut c_void, parameters: *mut c_void) -> *mut c_void;
    fn nw_connection_set_queue(connection: *mut c_void, queue: *mut c_void);
    fn nw_connection_set_state_changed_handler(connection: *mut c_void, handler: *const c_void);
    fn nw_connection_start(connection: *mut c_void);
    fn nw_connection_cancel(connection: *mut c_void);
    fn nw_connection_receive(
        connection: *mut c_void,
        minimum_incomplete_length: u32,
        maximum_length: u32,
        completion: *const c_void,
    );
    fn nw_connection_send(
        connection: *mut c_void,
        content: *mut c_void,
        context: *mut c_void,
        is_complete: bool,
        completion: *const c_void,
    );

    fn nw_error_get_error_domain(error: *mut c_void) -> i32;
    fn nw_error_get_error_code(error: *mut c_void) -> i32;

    fn nw_release(obj: *mut c_void);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(object: *mut c_void);
    fn dispatch_data_create(
        buffer: *const c_void,
        size: usize,
        queue: *mut c_void,
        destructor: *const c_void,
    ) -> *mut c_void;
    fn dispatch_data_get_size(data: *mut c_void) -> usize;
    fn dispatch_data_apply(data: *mut c_void, applier: *const c_void) -> bool;
}

const NW_CONNECTION_STATE_WAITING: i32 = 1;
const NW_CONNECTION_STATE_READY: i32 = 3;
const NW_CONNECTION_STATE_FAILED: i32 = 4;
const NW_CONNECTION_STATE_CANCELLED: i32 = 5;

const NW_ERROR_DOMAIN_POSIX: i32 = 1;
const NW_ERROR_DOMAIN_DNS: i32 = 2;
const NW_ERROR_DOMAIN_TLS: i32 = 3;

const fn multipath_raw(service: MultipathService) -> i32 {
    match service {
        MultipathService::Disabled => 0,
        MultipathService::Handover => 1,
        MultipathService::Interactive => 2,
        MultipathService::Aggregate => 3,
    }
}

/// Converts a nullable `nw_error_t` into an [`io::Error`].
fn nw_error_to_io(error: *mut c_void, fallback: &str) -> io::Error {
    if error.is_null() {
        return io::Error::other(fallback.to_owned());
    }
    let domain = unsafe { nw_error_get_error_domain(error) };
    let code = unsafe { nw_error_get_error_code(error) };
    match domain {
        NW_ERROR_DOMAIN_POSIX => io::Error::from_raw_os_error(code),
        NW_ERROR_DOMAIN_DNS => io::Error::other(format!("DNS error ({code})")),
        NW_ERROR_DOMAIN_TLS => io::Error::other(format!("TLS error ({code})")),
        _ => io::Error::other(format!(
            "Network.framework error (domain {domain}, code {code})"
        )),
    }
}

/// Copies all regions of a `dispatch_data_t` into a contiguous [`Bytes`] buffer.
fn dispatch_data_to_bytes(data: *mut c_void) -> Bytes {
    if data.is_null() {
        return Bytes::new();
    }
    let total = unsafe { dispatch_data_get_size(data) };
    if total == 0 {
        return Bytes::new();
    }
    let mut out = Vec::with_capacity(total);
    let out_ptr: *mut Vec<u8> = &raw mut out;
    let applier = StackBlock::new(
        move |_region: *mut c_void, _offset: usize, buffer: *const c_void, size: usize| -> u8 {
            if !buffer.is_null() && size > 0 {
                // SAFETY: `dispatch_data_apply` runs synchronously on the calling
                // stack frame and supplies a valid readable slice of `size` bytes.
                let slice = unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), size) };
                unsafe { (*out_ptr).extend_from_slice(slice) };
            }
            1
        },
    );
    unsafe {
        dispatch_data_apply(data, (&raw const applier).cast());
    }
    Bytes::from(out)
}

/// Configuration for connecting an [`NwConnection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NwConnectOptions {
    /// Multipath TCP scheduling service (`Disabled` uses standard TCP).
    pub multipath: MultipathService,
    /// When `true`, `nw_connection_state_waiting` keeps waiting for a usable
    /// network instead of failing immediately.
    pub waits_for_connectivity: bool,
    /// When `true`, disables Nagle's algorithm (`nw_tcp_options_set_no_delay`).
    pub no_delay: bool,
}

pub(crate) struct NwInner {
    conn: *mut c_void,
    queue: *mut c_void,
}

// SAFETY: `nw_connection_t` and `dispatch_queue_t` are thread-safe Apple
// reference-counted objects whose operations serialize on `queue`.
unsafe impl Send for NwInner {}
unsafe impl Sync for NwInner {}

impl Drop for NwInner {
    fn drop(&mut self) {
        unsafe {
            nw_connection_cancel(self.conn);
            nw_release(self.conn);
            dispatch_release(self.queue);
        }
    }
}

#[derive(Default)]
struct ReadState {
    pending: Bytes,
    eof: bool,
}

/// Completion-first TCP/MPTCP stream backed by Apple's `Network.framework`
/// (`nw_connection_t`).
pub struct NwConnection {
    inner: Arc<NwInner>,
    read: ReadState,
}

impl fmt::Debug for NwConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NwConnection")
            .field("buffered", &self.read.pending.len())
            .field("eof", &self.read.eof)
            .finish_non_exhaustive()
    }
}

/// Read half of a split [`NwConnection`].
pub struct NwReadHalf {
    inner: Arc<NwInner>,
    read: ReadState,
}

impl fmt::Debug for NwReadHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NwReadHalf")
            .field("buffered", &self.read.pending.len())
            .field("eof", &self.read.eof)
            .finish_non_exhaustive()
    }
}

/// Write half of a split [`NwConnection`].
#[derive(Clone)]
pub struct NwWriteHalf {
    inner: Arc<NwInner>,
}

impl fmt::Debug for NwWriteHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NwWriteHalf").finish_non_exhaustive()
    }
}

impl NwConnection {
    /// Connects to `(host, port)` over `Network.framework` TCP/MPTCP.
    ///
    /// # Errors
    ///
    /// Returns an error if `host` contains an interior NUL byte, if
    /// `Network.framework` fails to create the connection, or if the TCP
    /// handshake fails.
    pub async fn connect(host: &str, port: u16, options: NwConnectOptions) -> Result<Self, Error> {
        let (inner, ready_rx) = start_connect(host, port, options)?;

        match ready_rx.await {
            Ok(Ok(())) => Ok(Self {
                inner,
                read: ReadState::default(),
            }),
            Ok(Err(error)) => Err(Error::Io(error)),
            Err(_) => Err(Error::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection state channel closed",
            ))),
        }
    }

    /// Connects to a resolved [`SocketAddr`] over `Network.framework` TCP/MPTCP.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    pub async fn connect_addr(addr: SocketAddr, options: NwConnectOptions) -> Result<Self, Error> {
        let host = addr.ip().to_string();
        Self::connect(&host, addr.port(), options).await
    }

    /// Splits this connection into independent read and write halves for
    /// full-duplex protocols.
    #[must_use]
    pub fn split(self) -> (NwReadHalf, NwWriteHalf) {
        (
            NwReadHalf {
                inner: self.inner.clone(),
                read: self.read,
            },
            NwWriteHalf { inner: self.inner },
        )
    }

    /// Receives an owned chunk directly from `nw_connection_receive` (up to
    /// `max_len` bytes). Returns `Ok(None)` at clean EOF.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection failed or was reset.
    pub async fn recv_chunk(&mut self, max_len: usize) -> io::Result<Option<Bytes>> {
        recv_chunk_inner(&self.inner, &mut self.read, max_len).await
    }

    /// Completion-first read into an owned `compio_buf::IoBufMut`.
    pub async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        read_inner(&self.inner, &mut self.read, buf).await
    }

    /// Completion-first zero-copy write from an owned `compio_buf::IoBuf`.
    ///
    /// Transfers ownership of `buf` into `dispatch_data_create` with a custom
    /// destructor block so `Network.framework` transmits directly from `buf`
    /// without an intermediate copy, returning `buf` once released.
    pub async fn write<B: IoBuf + Send + 'static>(&mut self, buf: B) -> BufResult<usize, B> {
        write_inner(&self.inner, buf).await
    }

    /// Writes all initialized bytes of `buf` zero-copy.
    pub async fn write_all<B: IoBuf + Send + 'static>(&mut self, buf: B) -> BufResult<(), B> {
        let BufResult(res, buf) = self.write(buf).await;
        BufResult(res.map(drop), buf)
    }

    /// Writes a borrowed byte slice (copies once into a `dispatch_data_t`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the send fails.
    pub async fn write_slice(&mut self, data: &[u8]) -> io::Result<usize> {
        write_slice_inner(&self.inner, data).await
    }

    /// Half-closes the write side (`FIN`), signaling EOF to the peer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the final send fails.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        shutdown_inner(&self.inner).await
    }
}

impl NwReadHalf {
    /// Receives an owned chunk (up to `max_len` bytes). Returns `Ok(None)` at EOF.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the connection failed or was reset.
    pub async fn recv_chunk(&mut self, max_len: usize) -> io::Result<Option<Bytes>> {
        recv_chunk_inner(&self.inner, &mut self.read, max_len).await
    }

    /// Completion-first read into an owned `compio_buf::IoBufMut`.
    pub async fn read<B: IoBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        read_inner(&self.inner, &mut self.read, buf).await
    }
}

impl NwWriteHalf {
    /// Completion-first zero-copy write from an owned `compio_buf::IoBuf`.
    pub async fn write<B: IoBuf + Send + 'static>(&mut self, buf: B) -> BufResult<usize, B> {
        write_inner(&self.inner, buf).await
    }

    /// Writes all initialized bytes of `buf` zero-copy.
    pub async fn write_all<B: IoBuf + Send + 'static>(&mut self, buf: B) -> BufResult<(), B> {
        let BufResult(res, buf) = self.write(buf).await;
        BufResult(res.map(drop), buf)
    }

    /// Writes a borrowed byte slice (copies once into a `dispatch_data_t`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the send fails.
    pub async fn write_slice(&mut self, data: &[u8]) -> io::Result<usize> {
        write_slice_inner(&self.inner, data).await
    }

    /// Half-closes the write side (`FIN`), signaling EOF to the peer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the final send fails.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        shutdown_inner(&self.inner).await
    }
}

async fn recv_chunk_inner(
    inner: &Arc<NwInner>,
    read: &mut ReadState,
    max_len: usize,
) -> io::Result<Option<Bytes>> {
    if !read.pending.is_empty() {
        let take = read.pending.len().min(max_len.max(1));
        return Ok(Some(read.pending.split_to(take)));
    }
    if read.eof {
        return Ok(None);
    }
    let rx = start_recv(inner, max_len);

    match rx.await {
        Ok(Ok((bytes, is_complete))) => {
            if is_complete {
                read.eof = true;
            }
            if bytes.is_empty() {
                Ok(None)
            } else {
                Ok(Some(bytes))
            }
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Ok(None),
    }
}

fn start_connect(
    host: &str,
    port: u16,
    options: NwConnectOptions,
) -> Result<(Arc<NwInner>, oneshot::Receiver<io::Result<()>>), Error> {
    let host_c = CString::new(host)
        .map_err(|_| Error::Platform("host contains interior NUL byte".to_owned()))?;
    let port_c = CString::new(port.to_string())
        .map_err(|_| Error::Platform("port contains interior NUL byte".to_owned()))?;

    let params = if options.no_delay {
        let configure_tcp = StackBlock::new(|tcp_options: *mut c_void| {
            if !tcp_options.is_null() {
                unsafe { nw_tcp_options_set_no_delay(tcp_options, true) };
            }
        });
        unsafe {
            nw_parameters_create_secure_tcp(
                _nw_parameters_configure_protocol_disable,
                (&raw const configure_tcp).cast(),
            )
        }
    } else {
        unsafe {
            nw_parameters_create_secure_tcp(
                _nw_parameters_configure_protocol_disable,
                _nw_parameters_configure_protocol_default_configuration,
            )
        }
    };
    if params.is_null() {
        return Err(Error::Platform(
            "nw_parameters_create_secure_tcp returned null".to_owned(),
        ));
    }
    unsafe {
        nw_parameters_set_multipath_service(params, multipath_raw(options.multipath));
    }

    let endpoint = unsafe { nw_endpoint_create_host(host_c.as_ptr(), port_c.as_ptr()) };
    if endpoint.is_null() {
        unsafe { nw_release(params) };
        return Err(Error::Platform(
            "nw_endpoint_create_host returned null".to_owned(),
        ));
    }

    let conn = unsafe { nw_connection_create(endpoint, params) };
    unsafe {
        nw_release(endpoint);
        nw_release(params);
    }
    if conn.is_null() {
        return Err(Error::Platform(
            "nw_connection_create returned null".to_owned(),
        ));
    }

    let queue =
        unsafe { dispatch_queue_create(c"dev.zen-rs.zenpath.nw-connection".as_ptr(), ptr::null()) };
    if queue.is_null() {
        unsafe { nw_release(conn) };
        return Err(Error::Platform(
            "dispatch_queue_create returned null".to_owned(),
        ));
    }

    let (ready_tx, ready_rx) = oneshot::channel::<io::Result<()>>();
    let ready_tx = Arc::new(Mutex::new(Some(ready_tx)));
    let waits = options.waits_for_connectivity;
    let state_handler = RcBlock::new(move |state: i32, error: *mut c_void| {
        let outcome = match state {
            NW_CONNECTION_STATE_READY => Some(Ok(())),
            NW_CONNECTION_STATE_WAITING if !waits => {
                Some(Err(nw_error_to_io(error, "connection waiting for network")))
            }
            NW_CONNECTION_STATE_FAILED => Some(Err(nw_error_to_io(error, "connection failed"))),
            NW_CONNECTION_STATE_CANCELLED => Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection cancelled",
            ))),
            _ => None,
        };
        if let Some(outcome) = outcome {
            let tx = ready_tx.lock().expect("ready_tx lock poisoned").take();
            if let Some(tx) = tx {
                let _ = tx.send(outcome);
            }
        }
    });

    unsafe {
        nw_connection_set_queue(conn, queue);
        nw_connection_set_state_changed_handler(conn, RcBlock::as_ptr(&state_handler).cast());
        nw_connection_start(conn);
    }

    Ok((Arc::new(NwInner { conn, queue }), ready_rx))
}

fn start_recv(
    inner: &Arc<NwInner>,
    max_len: usize,
) -> oneshot::Receiver<io::Result<(Bytes, bool)>> {
    let max_u32 = u32::try_from(max_len.max(1)).unwrap_or(u32::MAX);
    let (tx, rx) = oneshot::channel::<io::Result<(Bytes, bool)>>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let completion = RcBlock::new(
        move |content: *mut c_void, _context: *mut c_void, is_complete: u8, error: *mut c_void| {
            let chunk = dispatch_data_to_bytes(content);
            let outcome = if !chunk.is_empty() {
                Ok((chunk, is_complete != 0))
            } else if !error.is_null() {
                Err(nw_error_to_io(error, "receive failed"))
            } else {
                Ok((Bytes::new(), true))
            };
            let sender = tx.lock().expect("recv tx lock poisoned").take();
            if let Some(sender) = sender {
                let _ = sender.send(outcome);
            }
        },
    );

    unsafe {
        nw_connection_receive(inner.conn, 1, max_u32, RcBlock::as_ptr(&completion).cast());
    }
    rx
}

async fn read_inner<B: IoBufMut>(
    inner: &Arc<NwInner>,
    read: &mut ReadState,
    mut buf: B,
) -> BufResult<usize, B> {
    let cap = buf.buf_capacity();
    if cap == 0 {
        return BufResult(Ok(0), buf);
    }
    match recv_chunk_inner(inner, read, cap).await {
        Ok(Some(mut chunk)) => {
            let n = chunk.len().min(cap);
            let dst = buf.buf_mut_ptr();
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), dst.cast::<u8>(), n);
                buf.set_len(n);
            }
            if n < chunk.len() {
                let _ = chunk.split_to(n);
                read.pending = chunk;
            }
            BufResult(Ok(n), buf)
        }
        Ok(None) => {
            unsafe { buf.set_len(0) };
            BufResult(Ok(0), buf)
        }
        Err(error) => BufResult(Err(error), buf),
    }
}

fn start_write<B: IoBuf + Send + 'static>(
    inner: &Arc<NwInner>,
    buf: B,
) -> (oneshot::Receiver<io::Result<()>>, oneshot::Receiver<B>) {
    let len = buf.buf_len();
    let ptr = buf.buf_ptr().cast::<c_void>();

    let (buf_tx, buf_rx) = oneshot::channel::<B>();
    let holder = Arc::new(Mutex::new(Some((buf, buf_tx))));
    let destructor = RcBlock::new(move || {
        let taken = holder
            .lock()
            .expect("destructor holder lock poisoned")
            .take();
        if let Some((buf, tx)) = taken {
            let _ = tx.send(buf);
        }
    });

    let data =
        unsafe { dispatch_data_create(ptr, len, inner.queue, RcBlock::as_ptr(&destructor).cast()) };

    let (send_tx, send_rx) = oneshot::channel::<io::Result<()>>();
    let send_tx = Arc::new(Mutex::new(Some(send_tx)));
    let completion = RcBlock::new(move |error: *mut c_void| {
        let outcome = if error.is_null() {
            Ok(())
        } else {
            Err(nw_error_to_io(error, "send failed"))
        };
        let tx = send_tx.lock().expect("send tx lock poisoned").take();
        if let Some(tx) = tx {
            let _ = tx.send(outcome);
        }
    });

    unsafe {
        nw_connection_send(
            inner.conn,
            data,
            _nw_content_context_default_message,
            false,
            RcBlock::as_ptr(&completion).cast(),
        );
        dispatch_release(data);
    }
    (send_rx, buf_rx)
}

async fn write_inner<B: IoBuf + Send + 'static>(
    inner: &Arc<NwInner>,
    buf: B,
) -> BufResult<usize, B> {
    let len = buf.buf_len();
    if len == 0 {
        return BufResult(Ok(0), buf);
    }
    let (send_rx, buf_rx) = start_write(inner, buf);

    let status = send_rx.await.unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "send completion cancelled",
        ))
    });
    let returned_buf = buf_rx
        .await
        .expect("dispatch_data destructor must return owned buffer");
    BufResult(status.map(|()| len), returned_buf)
}

fn start_write_slice(inner: &Arc<NwInner>, data: &[u8]) -> oneshot::Receiver<io::Result<()>> {
    // `DISPATCH_DATA_DESTRUCTOR_DEFAULT` is NULL in libdispatch, which copies
    // the slice synchronously before returning.
    let dispatch_data = unsafe {
        dispatch_data_create(
            data.as_ptr().cast::<c_void>(),
            data.len(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    let (send_tx, send_rx) = oneshot::channel::<io::Result<()>>();
    let send_tx = Arc::new(Mutex::new(Some(send_tx)));
    let completion = RcBlock::new(move |error: *mut c_void| {
        let outcome = if error.is_null() {
            Ok(())
        } else {
            Err(nw_error_to_io(error, "send failed"))
        };
        let tx = send_tx.lock().expect("send tx lock poisoned").take();
        if let Some(tx) = tx {
            let _ = tx.send(outcome);
        }
    });

    unsafe {
        nw_connection_send(
            inner.conn,
            dispatch_data,
            _nw_content_context_default_message,
            false,
            RcBlock::as_ptr(&completion).cast(),
        );
        dispatch_release(dispatch_data);
    }
    send_rx
}

async fn write_slice_inner(inner: &Arc<NwInner>, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    let send_rx = start_write_slice(inner, data);
    send_rx
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "send completion cancelled",
            ))
        })
        .map(|()| data.len())
}

fn start_shutdown(inner: &Arc<NwInner>) -> oneshot::Receiver<io::Result<()>> {
    let (send_tx, send_rx) = oneshot::channel::<io::Result<()>>();
    let send_tx = Arc::new(Mutex::new(Some(send_tx)));
    let completion = RcBlock::new(move |error: *mut c_void| {
        let outcome = if error.is_null() {
            Ok(())
        } else {
            Err(nw_error_to_io(error, "shutdown send failed"))
        };
        let tx = send_tx.lock().expect("shutdown tx lock poisoned").take();
        if let Some(tx) = tx {
            let _ = tx.send(outcome);
        }
    });

    unsafe {
        nw_connection_send(
            inner.conn,
            ptr::null_mut(),
            _nw_content_context_final_send,
            true,
            RcBlock::as_ptr(&completion).cast(),
        );
    }
    send_rx
}

async fn shutdown_inner(inner: &Arc<NwInner>) -> io::Result<()> {
    let send_rx = start_shutdown(inner);
    send_rx.await.unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "shutdown completion cancelled",
        ))
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    #[test]
    fn nw_connection_owned_buf_echo_and_split() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = "你好こんにちは안녕하세요 — zero-copy dispatch_data!".as_bytes();
        let expected = payload.to_vec();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            stream.write_all(&received).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });

        futures_executor::block_on(async move {
            let conn = NwConnection::connect_addr(
                addr,
                NwConnectOptions {
                    multipath: MultipathService::Handover,
                    waits_for_connectivity: false,
                    no_delay: true,
                },
            )
            .await
            .expect("NwConnection connects to loopback TCP");
            let (mut reader, mut writer) = conn.split();

            let BufResult(res, returned) = writer.write(expected.clone()).await;
            assert_eq!(res.unwrap(), expected.len());
            assert_eq!(returned, expected);
            writer.shutdown().await.unwrap();

            let mut got = Vec::new();
            let mut buf = Vec::with_capacity(16);
            loop {
                let BufResult(res, b) = reader.read(buf).await;
                let n = res.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&b[..n]);
                buf = b;
            }
            assert_eq!(got, expected);
        });

        server.join().unwrap();
    }
}
