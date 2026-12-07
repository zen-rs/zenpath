//! Apple `Network.framework` `nw_path_monitor_t` driver (iOS & macOS).

#![allow(unsafe_code)]

use std::{
    ffi::{c_char, c_void},
    ptr,
    sync::{Arc, Mutex},
};

use block2::RcBlock;

use super::{MonitorState, PathStatus, PlatformHandle};
use crate::Error;

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_path_monitor_create() -> *mut c_void;
    fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *mut c_void);
    fn nw_path_monitor_set_update_handler(monitor: *mut c_void, handler: *const c_void);
    fn nw_path_monitor_start(monitor: *mut c_void);
    fn nw_path_monitor_cancel(monitor: *mut c_void);

    fn nw_path_get_status(path: *mut c_void) -> i32;
    fn nw_path_is_expensive(path: *mut c_void) -> bool;
    fn nw_path_is_constrained(path: *mut c_void) -> bool;
    fn nw_path_is_equal(path: *mut c_void, other_path: *mut c_void) -> bool;

    fn nw_retain(obj: *mut c_void) -> *mut c_void;
    fn nw_release(obj: *mut c_void);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(object: *mut c_void);
}

const NW_PATH_STATUS_SATISFIED: i32 = 1;
const NW_PATH_STATUS_SATISFIABLE: i32 = 3;

struct RetainedPath(*mut c_void);

// SAFETY: `nw_path_t` is an immutable ref-counted Network.framework object
// safe to retain, compare, and release across threads.
unsafe impl Send for RetainedPath {}

impl Drop for RetainedPath {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { nw_release(self.0) };
        }
    }
}

pub(super) struct AppleMonitor {
    monitor: *mut c_void,
    queue: *mut c_void,
}

// SAFETY: `nw_path_monitor_t` and `dispatch_queue_t` are thread-safe Apple
// reference-counted objects cancelled and released on drop.
unsafe impl Send for AppleMonitor {}
unsafe impl Sync for AppleMonitor {}

impl PlatformHandle for AppleMonitor {}

impl AppleMonitor {
    pub(super) fn start(state: Arc<MonitorState>) -> Result<Self, Error> {
        let monitor = unsafe { nw_path_monitor_create() };
        if monitor.is_null() {
            return Err(Error::Platform(
                "nw_path_monitor_create returned null".to_owned(),
            ));
        }

        let label = c"dev.zen-rs.zenpath.path-monitor";
        let queue = unsafe { dispatch_queue_create(label.as_ptr(), ptr::null()) };
        if queue.is_null() {
            unsafe { nw_release(monitor) };
            return Err(Error::Platform(
                "dispatch_queue_create returned null".to_owned(),
            ));
        }

        let prev_path: Arc<Mutex<Option<RetainedPath>>> = Arc::new(Mutex::new(None));
        let handler = RcBlock::new(move |path: *mut c_void| {
            if path.is_null() {
                return;
            }
            let raw_status = unsafe { nw_path_get_status(path) };
            let status = match raw_status {
                NW_PATH_STATUS_SATISFIED => PathStatus::Satisfied,
                NW_PATH_STATUS_SATISFIABLE => PathStatus::RequiresConnection,
                _ => PathStatus::Unsatisfied,
            };
            let expensive = unsafe { nw_path_is_expensive(path) };
            let constrained = unsafe { nw_path_is_constrained(path) };

            let mut guard = prev_path.lock().expect("prev_path lock poisoned");
            let is_initial = guard.is_none();
            let path_changed = guard
                .as_ref()
                .is_some_and(|prev| !unsafe { nw_path_is_equal(prev.0, path) });

            let retained = unsafe { nw_retain(path) };
            *guard = Some(RetainedPath(retained));
            drop(guard);

            if is_initial {
                // Record initial OS reachability without bumping generation
                // so watchers do not treat startup as a network switch.
                let mut snap = state.snapshot.lock().expect("path snapshot lock poisoned");
                snap.status = status;
                snap.expensive = expensive;
                snap.constrained = constrained;
            } else if path_changed {
                let updated = state.update(status, expensive, constrained, true);
                tracing::debug!(
                    generation = updated.generation,
                    status = ?updated.status,
                    expensive = updated.expensive,
                    constrained = updated.constrained,
                    "Apple network path changed"
                );
            }
        });

        unsafe {
            nw_path_monitor_set_update_handler(monitor, RcBlock::as_ptr(&handler).cast());
            nw_path_monitor_set_queue(monitor, queue);
            nw_path_monitor_start(monitor);
        }
        drop(handler);

        Ok(Self { monitor, queue })
    }
}

impl Drop for AppleMonitor {
    fn drop(&mut self) {
        unsafe {
            nw_path_monitor_cancel(self.monitor);
            nw_release(self.monitor);
            dispatch_release(self.queue);
        }
    }
}
