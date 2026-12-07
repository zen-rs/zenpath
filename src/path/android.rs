//! Android `ConnectivityManager` path observer via `ndk-context` + JNI.
//!
//! Queries `ConnectivityManager.getActiveNetwork()`, `Network.getNetworkHandle()`,
//! and `getNetworkCapabilities()` (API 23+) and registers an
//! `OnNetworkActiveListener` via `jni-min-helper`'s [`DynamicProxy`] so path
//! changes wake watchers without shipping Java classes or binary `.dex` files.

#![allow(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use jni::{
    Env, JavaVM, jni_sig, jni_str,
    objects::{JObject, JValue},
    refs::{Global, LoaderContext},
};
use jni_min_helper::DynamicProxy;

use super::{MonitorState, PathStatus, PlatformHandle};
use crate::Error;

/// `NetworkCapabilities.NET_CAPABILITY_NOT_METERED`.
const NET_CAPABILITY_NOT_METERED: i32 = 11;
/// `NetworkCapabilities.NET_CAPABILITY_INTERNET`.
const NET_CAPABILITY_INTERNET: i32 = 12;
/// `NetworkCapabilities.NET_CAPABILITY_VALIDATED`.
const NET_CAPABILITY_VALIDATED: i32 = 16;
/// `NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED` (API 28+).
const NET_CAPABILITY_NOT_CONGESTED: i32 = 20;

pub(super) struct AndroidMonitor {
    vm: JavaVM,
    connectivity_manager: Global<JObject<'static>>,
    listener_proxy: Option<DynamicProxy>,
    state: Arc<MonitorState>,
    last_handle: Arc<AtomicI64>,
}

impl AndroidMonitor {
    pub(super) fn start(state: Arc<MonitorState>) -> Result<Self, Error> {
        let ctx = ndk_context::android_context();
        let vm_ptr = ctx.vm();
        let context_ptr = ctx.context();
        if vm_ptr.is_null() || context_ptr.is_null() {
            return Err(Error::Platform(
                "ndk-context JVM or Android Context is not initialized".to_owned(),
            ));
        }

        // SAFETY: `ndk-context` provides valid process-wide `JavaVM*` and Android `Context` jobject.
        let vm = unsafe { JavaVM::from_raw(vm_ptr.cast()) };
        let last_handle = Arc::new(AtomicI64::new(i64::MIN));

        let (connectivity_manager, listener_proxy) = vm
            .attach_current_thread(|env| -> Result<_, jni::errors::Error> {
                let context = unsafe { JObject::from_raw(env, context_ptr.cast()) };
                let service_name = env.new_string("connectivity")?;
                let cm = env
                    .call_method(
                        &context,
                        jni_str!("getSystemService"),
                        jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                        &[JValue::Object(&service_name)],
                    )?
                    .l()?;
                // Do not delete the global Android Context reference borrowed from ndk-context.
                let _ = context.into_raw();

                if cm.is_null() {
                    return Err(jni::errors::Error::NullPtr(
                        "ConnectivityManager unavailable",
                    ));
                }
                let cm_global = env.new_global_ref(&cm)?;

                // Seed initial path state without bumping generation.
                if let Ok((handle, status, expensive, constrained)) =
                    query_active_network(env, &cm_global)
                {
                    last_handle.store(handle, Ordering::Relaxed);
                    let mut snap = state.snapshot.lock().expect("path snapshot lock poisoned");
                    snap.status = status;
                    snap.expensive = expensive;
                    snap.constrained = constrained;
                }

                // Register `ConnectivityManager.OnNetworkActiveListener` for push wakeups.
                let cm_cb = env.new_global_ref(&cm)?;
                let state_cb = state.clone();
                let handle_cb = last_handle.clone();
                let proxy = DynamicProxy::build(
                    env,
                    &LoaderContext::None,
                    &[jni_str!(
                        "android.net.ConnectivityManager$OnNetworkActiveListener"
                    )],
                    move |env, _method, _args| {
                        poll_into_state(env, &cm_cb, &state_cb, &handle_cb);
                        Ok(JObject::null())
                    },
                )
                .ok();

                if let Some(ref proxy) = proxy {
                    let _ = env.call_method(
                        &cm_global,
                        jni_str!("addDefaultNetworkActiveListener"),
                        jni_sig!("(Landroid/net/ConnectivityManager$OnNetworkActiveListener;)V"),
                        &[JValue::Object(proxy.as_ref())],
                    );
                }

                Ok((cm_global, proxy))
            })
            .map_err(|error| Error::Platform(error.to_string()))?;

        Ok(Self {
            vm,
            connectivity_manager,
            listener_proxy,
            state,
            last_handle,
        })
    }
}

impl PlatformHandle for AndroidMonitor {
    fn refresh(&self) {
        let _ = self.vm.attach_current_thread(|env| {
            poll_into_state(
                env,
                &self.connectivity_manager,
                &self.state,
                &self.last_handle,
            );
            Ok::<_, jni::errors::Error>(())
        });
    }
}

impl Drop for AndroidMonitor {
    fn drop(&mut self) {
        if let Some(proxy) = self.listener_proxy.take() {
            let _ = self.vm.attach_current_thread(|env| {
                let _ = env.call_method(
                    &self.connectivity_manager,
                    jni_str!("removeDefaultNetworkActiveListener"),
                    jni_sig!("(Landroid/net/ConnectivityManager$OnNetworkActiveListener;)V"),
                    &[JValue::Object(proxy.as_ref())],
                );
                Ok::<_, jni::errors::Error>(())
            });
        }
    }
}

fn poll_into_state(
    env: &mut Env,
    cm: &Global<JObject<'static>>,
    state: &MonitorState,
    last_handle: &AtomicI64,
) {
    let Ok((handle, status, expensive, constrained)) = query_active_network(env, cm) else {
        return;
    };
    let prev = last_handle.swap(handle, Ordering::AcqRel);
    let handle_changed = prev != i64::MIN && prev != handle;
    let updated = state.update(status, expensive, constrained, handle_changed);
    if handle_changed {
        tracing::debug!(
            generation = updated.generation,
            network_handle = handle,
            status = ?updated.status,
            expensive = updated.expensive,
            constrained = updated.constrained,
            "Android default network changed"
        );
    }
}

fn query_active_network(
    env: &mut Env,
    cm: &Global<JObject<'static>>,
) -> Result<(i64, PathStatus, bool, bool), jni::errors::Error> {
    let network = env
        .call_method(
            cm,
            jni_str!("getActiveNetwork"),
            jni_sig!("()Landroid/net/Network;"),
            &[],
        )?
        .l()?;
    if network.is_null() {
        return Ok((0, PathStatus::Unsatisfied, false, false));
    }

    let handle = env
        .call_method(&network, jni_str!("getNetworkHandle"), jni_sig!("()J"), &[])?
        .j()?;

    let caps = env
        .call_method(
            cm,
            jni_str!("getNetworkCapabilities"),
            jni_sig!("(Landroid/net/Network;)Landroid/net/NetworkCapabilities;"),
            &[JValue::Object(&network)],
        )?
        .l()?;
    if caps.is_null() {
        return Ok((handle, PathStatus::Unsatisfied, false, false));
    }

    let has_cap = |env: &mut Env, cap: i32| -> bool {
        env.call_method(
            &caps,
            jni_str!("hasCapability"),
            jni_sig!("(I)Z"),
            &[JValue::Int(cap)],
        )
        .and_then(jni::objects::JValueOwned::z)
        .unwrap_or(false)
    };

    let has_internet = has_cap(env, NET_CAPABILITY_INTERNET);
    let validated = has_cap(env, NET_CAPABILITY_VALIDATED);
    let not_metered = has_cap(env, NET_CAPABILITY_NOT_METERED);
    let not_congested = has_cap(env, NET_CAPABILITY_NOT_CONGESTED);

    let status = if has_internet && validated {
        PathStatus::Satisfied
    } else {
        PathStatus::Unsatisfied
    };
    Ok((handle, status, !not_metered, !not_congested))
}
