//! The translator installs Chimera's per-thread host alternate signal stack
//! while a guest runs and restores the embedder's own alternate stack when the
//! sandbox returns, even across repeated runs that catch and deliver signals.
//!
//! The test runs without the libtest harness, so the sandbox runs on the
//! process's main thread, whose alternate stack is the one checked.

#[cfg(target_os = "linux")]
use std::{
    mem,
    process::ExitCode,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(target_os = "linux")]
use chimera::{Backend, Sandbox, SystemCall, SystemCalls};
use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// Records whether Chimera's alternate stack is active during guest syscalls.
#[cfg(target_os = "linux")]
struct AltStackObserver {
    caller_sp: usize,
    saw_chimera_stack: Arc<AtomicBool>,
    saw_unexpected_stack: Arc<AtomicBool>,
}

#[cfg(target_os = "linux")]
impl SystemCalls for AltStackObserver {
    fn pre_syscall(&self, _call: &SystemCall) {
        let mut during: libc::stack_t = unsafe { mem::zeroed() };
        let ok = unsafe { libc::sigaltstack(ptr::null(), &mut during) } == 0
            && !during.ss_sp.is_null()
            && during.ss_sp as usize != self.caller_sp
            && during.ss_flags == 0
            && during.ss_size >= 64 * 1024;
        if ok {
            self.saw_chimera_stack.store(true, Ordering::Relaxed);
        } else {
            self.saw_unexpected_stack.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let mut stack = vec![0u8; 64 * 1024];
    let ss = libc::stack_t {
        ss_sp: stack.as_mut_ptr().cast(),
        ss_flags: 0,
        ss_size: stack.len(),
    };
    assert_eq!(unsafe { libc::sigaltstack(&ss, ptr::null_mut()) }, 0);

    for run in 1..=2 {
        let saw_chimera_stack = Arc::new(AtomicBool::new(false));
        let saw_unexpected_stack = Arc::new(AtomicBool::new(false));

        let mut sandbox = Sandbox::new("/bin/sh").expect("sandbox");
        sandbox.backend(Backend::Translator);
        sandbox.system_calls(AltStackObserver {
            caller_sp: ss.ss_sp as usize,
            saw_chimera_stack: Arc::clone(&saw_chimera_stack),
            saw_unexpected_stack: Arc::clone(&saw_unexpected_stack),
        });
        sandbox.args(["-c", "trap 'exit 42' USR1; kill -USR1 $$; exit 1"]);
        let status = sandbox.run().expect("run");
        if status.code() != 42 {
            eprintln!("run {run}: guest exited with status {}", status.code());
            return ExitCode::FAILURE;
        }
        if !saw_chimera_stack.load(Ordering::Relaxed) {
            eprintln!("run {run}: never observed Chimera's alternate stack during guest syscalls");
            return ExitCode::FAILURE;
        }
        if saw_unexpected_stack.load(Ordering::Relaxed) {
            eprintln!("run {run}: observed an unexpected alternate stack during guest syscalls");
            return ExitCode::FAILURE;
        }
        let mut now: libc::stack_t = unsafe { mem::zeroed() };
        assert_eq!(unsafe { libc::sigaltstack(ptr::null(), &mut now) }, 0);
        if now.ss_sp != ss.ss_sp || now.ss_size != ss.ss_size || now.ss_flags != ss.ss_flags {
            eprintln!(
                "run {run}: alternate stack is {:p}+{:#x} (flags {:#x}), not the program's {:p}+{:#x} (flags {:#x})",
                now.ss_sp, now.ss_size, now.ss_flags, ss.ss_sp, ss.ss_size, ss.ss_flags
            );
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

/// Per-thread host `sigaltstack` restoration is a Linux check.
#[cfg(not(target_os = "linux"))]
fn main() {}
