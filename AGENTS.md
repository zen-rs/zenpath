# Zenpath

Cross-platform completion-first async network path monitoring and MPTCP transport for Rust.

## Build and test

Requires Rust edition 2024.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo test --doc --all-features
```

## Layout

```
src/
  lib.rs          — Public API, re-exports (`compio_buf`, `PathMonitor`, `mptcp`, `apple`)
  error.rs        — Error types
  path/
    mod.rs        — `PathMonitor`, `PathWatcher`, `PathSnapshot`, `PathStatus`
    apple.rs      — Apple `Network.framework` `nw_path_monitor_t` C FFI driver
    android.rs    — Android `ConnectivityManager` (`ndk-context` + JNI) path observer
  mptcp/
    mod.rs        — `MultipathService`, `MptcpPolicy`, cross-platform helpers
    linux.rs      — Linux `IPPROTO_MPTCP` (262) socket creation & listener binding
    apple.rs      — Apple `Network.framework` `nw_connection_t` completion-first stream (`NwConnection`)
    compat.rs     — Optional `futures-io` `AsyncRead`/`AsyncWrite` adapter (`NwCompat`)
```

## Architecture

- Completion-first owned-buffer I/O reusing `compio_buf::{IoBuf, IoBufMut, BufResult}`.
- No global state or `static` singletons: every `PathMonitor` owns its monitor lifecycle and cancels/unregisters cleanly on drop.
- Apple `NwConnection` transfers owned buffers zero-copy into `dispatch_data_create` with a completion destructor block and receives owned chunks directly from `nw_connection_receive`.
- Linux `IPPROTO_MPTCP` returns configured `socket2::Socket` / `std::net::TcpListener` handles so `compio` (`io_uring`), `tokio`, and `async-net` drive them natively without losing completion semantics.
