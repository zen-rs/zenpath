//! Cross-platform completion-first async network path monitoring and MPTCP
//! transport.
//!
//! - [`PathMonitor`] / [`PathWatcher`] observe system network path transitions
//!   (Wi-Fi, cellular, VPN, offline/online) on Apple (`Network.framework`
//!   `nw_path_monitor`) and Android (`ConnectivityManager`), with a manual
//!   notification hook on every platform.
//! - [`mptcp`] provides Linux `IPPROTO_MPTCP` socket creation and listener
//!   binding (preserving native `io_uring` / `compio` / `tokio` completion and
//!   readiness semantics) and Apple `Network.framework` completion-first
//!   [`mptcp::apple::NwConnection`] streams using [`compio_buf`] owned buffers.

pub use compio_buf;

pub mod error;
pub mod mptcp;
pub mod path;

pub use error::Error;
pub use mptcp::{MptcpPolicy, MultipathService};
pub use path::{PathMonitor, PathSnapshot, PathStatus, PathWatcher};
