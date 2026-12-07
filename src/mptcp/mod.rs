//! Cross-platform Multipath TCP (MPTCP) policies and platform transports.

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple;

#[cfg(all(feature = "futures-io", any(target_os = "macos", target_os = "ios")))]
pub mod compat;

/// Scheduling policy for Multipath TCP subflows across network interfaces.
///
/// Mirrors Apple's `nw_multipath_service_t` / `NSURLSessionMultipathServiceType`
/// and serves as a cross-platform policy intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MultipathService {
    /// Multipath TCP is disabled.
    #[default]
    Disabled,
    /// Use a backup interface (e.g. cellular) only when the primary interface
    /// (e.g. Wi-Fi) degrades or disappears.
    Handover,
    /// Use the backup interface more aggressively to reduce tail latency.
    Interactive,
    /// Stripe traffic across all available interfaces for higher throughput.
    Aggregate,
}

/// Whether a connection or listener should attempt Multipath TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MptcpPolicy {
    /// Use standard single-path TCP.
    #[default]
    Disabled,
    /// Attempt MPTCP when the OS/kernel supports it, falling back cleanly to
    /// standard TCP if the kernel or platform does not support MPTCP.
    Preferred(MultipathService),
    /// Require MPTCP socket creation; fail with [`crate::Error::Unsupported`]
    /// or an I/O error if the platform or kernel cannot create an MPTCP socket.
    Required(MultipathService),
}

impl MptcpPolicy {
    /// Returns the requested [`MultipathService`], or [`MultipathService::Disabled`]
    /// when MPTCP is disabled.
    #[must_use]
    pub const fn service(self) -> MultipathService {
        match self {
            Self::Disabled => MultipathService::Disabled,
            Self::Preferred(service) | Self::Required(service) => service,
        }
    }

    /// Whether MPTCP is requested (either preferred or required).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(
            self,
            Self::Disabled
                | Self::Preferred(MultipathService::Disabled)
                | Self::Required(MultipathService::Disabled)
        )
    }

    /// Whether falling back to standard TCP is disallowed.
    #[must_use]
    pub const fn is_required(self) -> bool {
        matches!(self, Self::Required(service) if !matches!(service, MultipathService::Disabled))
    }
}
