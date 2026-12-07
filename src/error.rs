//! Error types for `zenpath`.

use std::io;

use thiserror::Error;

/// Errors returned by `zenpath` path monitors and MPTCP transports.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// Underlying operating-system I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Requested capability (such as MPTCP) is unsupported on this platform or kernel.
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),

    /// Network path is currently unavailable.
    #[error("network path unavailable")]
    PathUnavailable,

    /// Platform framework error (Apple Network.framework, Android JNI, etc.).
    #[error("platform network error: {0}")]
    Platform(String),
}

impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(io) => io,
            Error::Unsupported(msg) => Self::new(io::ErrorKind::Unsupported, msg),
            Error::PathUnavailable => Self::new(
                io::ErrorKind::NetworkUnreachable,
                "network path unavailable",
            ),
            Error::Platform(msg) => Self::other(msg),
        }
    }
}
