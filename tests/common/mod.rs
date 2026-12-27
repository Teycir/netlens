use std::ops::{Deref, DerefMut};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

/// A spawned collector that cannot outlive its test: a bare `Child` keeps
/// running after a failed assertion.
pub struct Monitor(Child);

impl Monitor {
    pub fn spawn(cmd: &mut Command) -> Self {
        // Covers a test run that is killed, where `drop` never runs.
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        Self(cmd.spawn().expect("spawn monitor"))
    }
}

impl Deref for Monitor {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for Monitor {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
