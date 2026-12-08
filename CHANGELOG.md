# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/zen-rs/zenpath/compare/v0.0.0...v0.1.0) - 2026-12-08

### Added

- *(mptcp)* add linux::connect_nonblocking helper
- *(apple)* expose no_delay on NwConnectOptions via nw_tcp_options_set_no_delay
- initial zenpath completion-first path monitor and MPTCP crate

### Fixed

- size Linux MPTCP echo buffer to payload and drop needless borrow on Android
- resolve Linux, Windows, and Android compilation issues

### Other

- *(release)* publish zenpath to crates.io via OIDC
