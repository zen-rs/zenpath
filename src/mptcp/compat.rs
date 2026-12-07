//! Readiness-based [`futures_io::AsyncRead`] / [`futures_io::AsyncWrite`]
//! compatibility wrapper around Apple's completion-first [`NwConnection`].
//!
//! Gated behind the `futures-io` feature for readiness consumers such as
//! `HyperBackend`.

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_io::{AsyncRead, AsyncWrite};

use super::apple::{NwConnection, NwReadHalf, NwWriteHalf};

type ReadFut = Pin<Box<dyn Future<Output = (NwReadHalf, io::Result<Option<Bytes>>)> + Send>>;
type WriteFut = Pin<Box<dyn Future<Output = (NwWriteHalf, io::Result<usize>)> + Send>>;
type CloseFut = Pin<Box<dyn Future<Output = (NwWriteHalf, io::Result<()>)> + Send>>;

enum ReaderState {
    Idle(NwReadHalf),
    Reading(ReadFut),
    Poisoned,
}

enum WriterState {
    Idle(NwWriteHalf),
    Writing(WriteFut),
    Closing(CloseFut),
    Poisoned,
}

/// [`futures_io::AsyncRead`] + [`futures_io::AsyncWrite`] adapter over [`NwConnection`].
pub struct NwCompat {
    reader: ReaderState,
    writer: WriterState,
    buffered: Bytes,
}

impl fmt::Debug for NwCompat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NwCompat")
            .field("buffered", &self.buffered.len())
            .finish_non_exhaustive()
    }
}

impl NwCompat {
    /// Wraps a connected [`NwConnection`] for readiness-based I/O.
    #[must_use]
    pub fn new(conn: NwConnection) -> Self {
        let (read_half, write_half) = conn.split();
        Self {
            reader: ReaderState::Idle(read_half),
            writer: WriterState::Idle(write_half),
            buffered: Bytes::new(),
        }
    }
}

impl From<NwConnection> for NwCompat {
    fn from(conn: NwConnection) -> Self {
        Self::new(conn)
    }
}

impl AsyncRead for NwCompat {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.buffered.is_empty() {
            let n = self.buffered.len().min(buf.len());
            buf[..n].copy_from_slice(&self.buffered.split_to(n));
            return Poll::Ready(Ok(n));
        }

        loop {
            match std::mem::replace(&mut self.reader, ReaderState::Poisoned) {
                ReaderState::Idle(mut half) => {
                    let max_len = buf.len().max(16 * 1024);
                    let fut = Box::pin(async move {
                        let res = half.recv_chunk(max_len).await;
                        (half, res)
                    });
                    self.reader = ReaderState::Reading(fut);
                }
                ReaderState::Reading(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.reader = ReaderState::Reading(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((half, res)) => {
                        self.reader = ReaderState::Idle(half);
                        match res {
                            Ok(Some(mut chunk)) => {
                                let n = chunk.len().min(buf.len());
                                buf[..n].copy_from_slice(&chunk.split_to(n));
                                self.buffered = chunk;
                                return Poll::Ready(Ok(n));
                            }
                            Ok(None) => return Poll::Ready(Ok(0)),
                            Err(error) => return Poll::Ready(Err(error)),
                        }
                    }
                },
                ReaderState::Poisoned => {
                    return Poll::Ready(Err(io::Error::other("NwCompat reader state poisoned")));
                }
            }
        }
    }
}

impl AsyncWrite for NwCompat {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match std::mem::replace(&mut self.writer, WriterState::Poisoned) {
                WriterState::Idle(mut half) => {
                    let owned = buf.to_vec();
                    let fut = Box::pin(async move {
                        let compio_buf::BufResult(res, _) = half.write(owned).await;
                        (half, res)
                    });
                    self.writer = WriterState::Writing(fut);
                }
                WriterState::Writing(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.writer = WriterState::Writing(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((half, res)) => {
                        self.writer = WriterState::Idle(half);
                        return Poll::Ready(res);
                    }
                },
                WriterState::Closing(fut) => {
                    self.writer = WriterState::Closing(fut);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "write after close",
                    )));
                }
                WriterState::Poisoned => {
                    return Poll::Ready(Err(io::Error::other("NwCompat writer state poisoned")));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match std::mem::replace(&mut self.writer, WriterState::Poisoned) {
            WriterState::Idle(half) => {
                self.writer = WriterState::Idle(half);
                Poll::Ready(Ok(()))
            }
            WriterState::Writing(mut fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    self.writer = WriterState::Writing(fut);
                    Poll::Pending
                }
                Poll::Ready((half, res)) => {
                    self.writer = WriterState::Idle(half);
                    Poll::Ready(res.map(drop))
                }
            },
            WriterState::Closing(mut fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => {
                    self.writer = WriterState::Closing(fut);
                    Poll::Pending
                }
                Poll::Ready((half, res)) => {
                    self.writer = WriterState::Idle(half);
                    Poll::Ready(res)
                }
            },
            WriterState::Poisoned => {
                Poll::Ready(Err(io::Error::other("NwCompat writer state poisoned")))
            }
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match std::mem::replace(&mut self.writer, WriterState::Poisoned) {
                WriterState::Idle(mut half) => {
                    let fut = Box::pin(async move {
                        let res = half.shutdown().await;
                        (half, res)
                    });
                    self.writer = WriterState::Closing(fut);
                }
                WriterState::Writing(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.writer = WriterState::Writing(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((half, res)) => {
                        self.writer = WriterState::Idle(half);
                        if let Err(error) = res {
                            return Poll::Ready(Err(error));
                        }
                    }
                },
                WriterState::Closing(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.writer = WriterState::Closing(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((half, res)) => {
                        self.writer = WriterState::Idle(half);
                        return Poll::Ready(res);
                    }
                },
                WriterState::Poisoned => {
                    return Poll::Ready(Err(io::Error::other("NwCompat writer state poisoned")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::mptcp::{MultipathService, apple::NwConnectOptions};

    #[test]
    fn nw_compat_futures_io_echo() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = "你好こんにちは안녕하세요 — futures-io compat".as_bytes();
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
            .unwrap();
            let mut compat = NwCompat::new(conn);
            compat.write_all(&expected).await.unwrap();
            compat.close().await.unwrap();

            let mut got = Vec::new();
            compat.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);
        });

        server.join().unwrap();
    }
}
