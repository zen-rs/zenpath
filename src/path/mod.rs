//! System network path monitoring and change notifications.

use std::{
    fmt,
    sync::{Arc, Mutex},
};

use event_listener::Event;

use crate::Error;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;

#[cfg(target_os = "android")]
mod android;

/// Reachability status of the host's default network path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PathStatus {
    /// A usable route is available to send and receive traffic.
    #[default]
    Satisfied,
    /// No usable route is currently available (offline, interface down, policy block).
    Unsatisfied,
    /// No route is active yet, but a connection attempt may bring one up (on-demand VPN / cellular).
    RequiresConnection,
}

/// Point-in-time snapshot of the host's network path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathSnapshot {
    /// Monotonically increasing generation bumped on every observed path transition.
    pub generation: u64,
    /// Current reachability status.
    pub status: PathStatus,
    /// Whether the active path traverses an expensive (e.g. metered cellular) interface.
    pub expensive: bool,
    /// Whether the active path is constrained (e.g. Low Data Mode / congested).
    pub constrained: bool,
}

impl Default for PathSnapshot {
    fn default() -> Self {
        Self {
            generation: 0,
            status: PathStatus::Satisfied,
            expensive: false,
            constrained: false,
        }
    }
}

pub(crate) struct MonitorState {
    snapshot: Mutex<PathSnapshot>,
    changed: Event,
}

impl MonitorState {
    const fn new(initial: PathSnapshot) -> Self {
        Self {
            snapshot: Mutex::new(initial),
            changed: Event::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> PathSnapshot {
        *self.snapshot.lock().expect("path snapshot lock poisoned")
    }

    /// Updates path attributes, bumping `generation` when `force_bump` is true
    /// or any attribute changed, and wakes all waiting [`PathWatcher`]s.
    pub(crate) fn update(
        &self,
        status: PathStatus,
        expensive: bool,
        constrained: bool,
        force_bump: bool,
    ) -> PathSnapshot {
        let updated = {
            let mut guard = self.snapshot.lock().expect("path snapshot lock poisoned");
            let changed = force_bump
                || guard.status != status
                || guard.expensive != expensive
                || guard.constrained != constrained;
            if changed {
                guard.generation = guard.generation.wrapping_add(1);
                guard.status = status;
                guard.expensive = expensive;
                guard.constrained = constrained;
            }
            (*guard, changed)
        };
        if updated.1 {
            self.changed.notify(usize::MAX);
        }
        updated.0
    }

    /// Unconditionally bumps `generation` without altering reachability flags.
    pub(crate) fn bump(&self) -> PathSnapshot {
        let snap = {
            let mut guard = self.snapshot.lock().expect("path snapshot lock poisoned");
            guard.generation = guard.generation.wrapping_add(1);
            *guard
        };
        self.changed.notify(usize::MAX);
        snap
    }
}

/// Platform driver handle kept alive for as long as the [`PathMonitor`] lives.
trait PlatformHandle: Send + Sync {
    /// Optionally polls/refreshes state from the OS when a snapshot is read.
    fn refresh(&self) {}
}

struct ManualHandle;
impl PlatformHandle for ManualHandle {}

struct MonitorInner {
    state: Arc<MonitorState>,
    handle: Box<dyn PlatformHandle>,
}

/// Monitors system network path changes and notifies subscribed [`PathWatcher`]s.
///
/// Cloning a `PathMonitor` shares the same underlying OS monitor without global
/// state; when the last clone and every [`PathWatcher`] referencing it are
/// dropped, the OS monitor is cancelled and unregistered cleanly.
#[derive(Clone)]
pub struct PathMonitor {
    inner: Arc<MonitorInner>,
}

impl fmt::Debug for PathMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathMonitor")
            .field("snapshot", &self.inner.state.snapshot())
            .finish()
    }
}

impl PathMonitor {
    /// Starts the platform's native network path monitor:
    ///
    /// - Apple (iOS / macOS): `Network.framework` `nw_path_monitor_t`.
    /// - Android: `ConnectivityManager` (`ndk-context` + JNI).
    /// - Other targets: manual-only monitor (starts [`PathStatus::Satisfied`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the platform monitor fails to initialize (for
    /// example, on Android before `ndk-context` has been initialized).
    pub fn try_system() -> Result<Self, Error> {
        let state = Arc::new(MonitorState::new(PathSnapshot::default()));
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let handle: Box<dyn PlatformHandle> = Box::new(apple::AppleMonitor::start(state.clone())?);

        #[cfg(target_os = "android")]
        let handle: Box<dyn PlatformHandle> =
            Box::new(android::AndroidMonitor::start(state.clone())?);

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "android")))]
        let handle: Box<dyn PlatformHandle> = Box::new(ManualHandle);

        Ok(Self {
            inner: Arc::new(MonitorInner { state, handle }),
        })
    }

    /// Starts the platform monitor, falling back to a manual monitor (logging a
    /// warning) if the OS monitor cannot initialize in the current environment.
    #[must_use]
    pub fn system() -> Self {
        match Self::try_system() {
            Ok(monitor) => monitor,
            Err(error) => {
                tracing::warn!(%error, "platform network path monitor unavailable; using manual monitor");
                Self::manual()
            }
        }
    }

    /// Creates a manual-only monitor with no background OS observer.
    ///
    /// Useful in tests or environments where the host application drives path
    /// transitions explicitly via [`notify_change`](Self::notify_change) and
    /// [`set_status`](Self::set_status).
    #[must_use]
    pub fn manual() -> Self {
        let state = Arc::new(MonitorState::new(PathSnapshot::default()));
        Self {
            inner: Arc::new(MonitorInner {
                state,
                handle: Box::new(ManualHandle),
            }),
        }
    }

    /// Returns the latest [`PathSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> PathSnapshot {
        self.inner.handle.refresh();
        self.inner.state.snapshot()
    }

    /// Current network generation counter.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.snapshot().generation
    }

    /// Creates a new [`PathWatcher`] initialized at the current generation.
    #[must_use]
    pub fn watcher(&self) -> PathWatcher {
        let current = self.snapshot();
        PathWatcher {
            inner: self.inner.clone(),
            seen_generation: current.generation,
        }
    }

    /// Manually signals a network path transition, bumping [`PathSnapshot::generation`]
    /// and waking all subscribed [`PathWatcher`]s.
    pub fn notify_change(&self) {
        let _ = self.inner.state.bump();
    }

    /// Updates path reachability and flags, bumping [`PathSnapshot::generation`]
    /// if anything changed and waking all subscribed [`PathWatcher`]s.
    pub fn set_status(&self, status: PathStatus, expensive: bool, constrained: bool) {
        let _ = self
            .inner
            .state
            .update(status, expensive, constrained, false);
    }
}

/// Per-consumer subscription to a [`PathMonitor`].
///
/// Tracks the last generation observed by this consumer so `changed()` never
/// misses a transition that happened between polls.
#[derive(Clone)]
pub struct PathWatcher {
    inner: Arc<MonitorInner>,
    seen_generation: u64,
}

impl fmt::Debug for PathWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathWatcher")
            .field("seen_generation", &self.seen_generation)
            .field("current", &self.inner.state.snapshot())
            .finish()
    }
}

impl PathWatcher {
    /// Returns the latest snapshot without advancing this watcher's cursor.
    #[must_use]
    pub fn snapshot(&self) -> PathSnapshot {
        self.inner.handle.refresh();
        self.inner.state.snapshot()
    }

    /// Waits until the monitor's [`PathSnapshot::generation`] advances past the
    /// last generation seen by this watcher, then returns the new snapshot.
    pub async fn changed(&mut self) -> PathSnapshot {
        loop {
            let listener = self.inner.state.changed.listen();
            let current = self.snapshot();
            if current.generation != self.seen_generation {
                self.seen_generation = current.generation;
                return current;
            }
            listener.await;
        }
    }

    /// Waits until the network path status is [`PathStatus::Satisfied`].
    ///
    /// Returns immediately if the path is already satisfied.
    pub async fn wait_satisfied(&mut self) -> PathSnapshot {
        loop {
            let listener = self.inner.state.changed.listen();
            let current = self.snapshot();
            self.seen_generation = current.generation;
            if current.status == PathStatus::Satisfied {
                return current;
            }
            listener.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_monitor_notifies_watchers_and_waits_for_satisfied() {
        let monitor = PathMonitor::manual();
        let mut watcher = monitor.watcher();
        assert_eq!(monitor.generation(), 0);
        assert_eq!(monitor.snapshot().status, PathStatus::Satisfied);

        monitor.set_status(PathStatus::Unsatisfied, false, false);
        let snap = monitor.snapshot();
        assert_eq!(snap.generation, 1);
        assert_eq!(snap.status, PathStatus::Unsatisfied);

        let observed = futures_executor::block_on(watcher.changed());
        assert_eq!(observed.generation, 1);
        assert_eq!(observed.status, PathStatus::Unsatisfied);

        let m2 = monitor;
        let handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            m2.set_status(PathStatus::Satisfied, true, false);
        });
        let ready = futures_executor::block_on(watcher.wait_satisfied());
        handle.join().unwrap();
        assert_eq!(ready.status, PathStatus::Satisfied);
        assert!(ready.expensive);
        assert_eq!(ready.generation, 2);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_system_monitor_starts_and_drops_cleanly() {
        let monitor = PathMonitor::try_system().expect("nw_path_monitor starts on macOS");
        // Give the serial dispatch queue a moment to deliver the initial path.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let snap = monitor.snapshot();
        assert_eq!(snap.generation, 0);
        drop(monitor);
    }
}
