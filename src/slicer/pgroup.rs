// SPDX-License-Identifier: Apache-2.0

//! Process groups for `run_bounded` children: group `SIGKILL` and forwarding of the
//! terminating signals a terminal or launchd sends (`FORWARDED`).

use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};

const FORWARDED: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
const MAX_LIVE_GROUPS: usize = 16;
static LIVE_GROUPS: [AtomicI32; MAX_LIVE_GROUPS] = [const { AtomicI32::new(0) }; MAX_LIVE_GROUPS];
static CAUGHT_SIGNAL: AtomicI32 = AtomicI32::new(0);

pub(crate) fn kill_group(pgid: libc::pid_t) {
    // SAFETY: `killpg` takes plain integers and touches no memory.
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
}

fn reraise(sig: libc::c_int) {
    // SAFETY: `signal`, `kill` and `getpid` are async-signal-safe and take plain integers.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::kill(libc::getpid(), sig);
    }
}

extern "C" fn forward_signal(sig: libc::c_int) {
    // SAFETY: `__error` returns this thread's errno slot, valid for the thread's lifetime.
    let saved_errno = unsafe { *libc::__error() };
    let mut live = false;
    for slot in &LIVE_GROUPS {
        let pgid = slot.load(Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: async-signal-safe and memory-safe for any `pgid`.
            unsafe { libc::killpg(pgid, sig) };
        }
        live |= pgid != 0;
    }
    if live {
        let _ = CAUGHT_SIGNAL.compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst);
    } else {
        reraise(sig);
    }
    // SAFETY: writes back the errno the interrupted code may still read.
    unsafe { *libc::__error() = saved_errno };
}

pub(crate) fn install_signal_forwarding() -> io::Result<()> {
    static INSTALLED: OnceLock<Result<(), i32>> = OnceLock::new();
    let install = || -> Result<(), i32> {
        for sig in FORWARDED {
            // SAFETY: `sigaction` is POD, valid when zeroed; pointers are to live locals.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 {
                    return Err(sig);
                }
                if old.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = forward_signal as extern "C" fn(libc::c_int) as usize;
                new.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut new.sa_mask);
                if libc::sigaction(sig, &new, std::ptr::null_mut()) != 0 {
                    return Err(sig);
                }
            }
        }
        Ok(())
    };
    INSTALLED
        .get_or_init(install)
        .map_err(|sig| io::Error::other(format!("unable to install a handler for signal {sig}")))
}

pub(crate) struct GroupSlot(&'static AtomicI32);

impl GroupSlot {
    pub(crate) fn reserve() -> io::Result<Self> {
        LIVE_GROUPS
            .iter()
            .find(|slot| {
                slot.compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .map(Self)
            .ok_or_else(|| io::Error::other("too many concurrent slicer subprocesses"))
    }

    pub(crate) fn set(&self, pgid: libc::pid_t) {
        self.0.store(pgid, Ordering::SeqCst);
        let sig = CAUGHT_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 {
            // SAFETY: plain integers; `pgid` is the group just spawned.
            unsafe { libc::killpg(pgid, sig) };
        }
    }
}

impl Drop for GroupSlot {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
        let sig = CAUGHT_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 && LIVE_GROUPS.iter().all(|s| s.load(Ordering::SeqCst) == 0) {
            reraise(sig);
        }
    }
}

pub(crate) fn caught_signal() -> bool {
    CAUGHT_SIGNAL.load(Ordering::SeqCst) != 0
}
