use crate::fu::{ensure_dirs, tmp_path};
use anyhow::{anyhow, Result};
use std::process::Command;

#[derive(Clone, Copy, PartialEq)]
pub enum Output {
    Discard,
    Append,
    Capture,
}

pub struct Shell {
    pub cmd: String,
    pub output: Output,
}

#[macro_export]
macro_rules! sh {
    ($($a:expr),*) => {
        $crate::shell::Shell::new(shlex::try_join([$($a),*].iter().copied()))?
    };
}

impl Shell {
    #[cfg_attr(neg_inline_new, inline)]
    pub fn new(cmd: Result<String, shlex::QuoteError>) -> Result<Self> {
        Ok(Self { cmd: cmd?, output: Output::Capture })
    }

    #[cfg_attr(not(neg_untracked_run), track_caller)]
    pub fn run(self) -> Result<()> {
        self.wait_inner()
    }

    /// 0x1536720
    pub fn output(self) -> Result<String> {
        let command = self.cmd;
        let output = Command::new("/bin/sh")
            .args(["-c", &command])
            .output()
            .map_err(|error| anyhow!("output error {command}: {error}"))?;
        if output.status.success() {
            Ok(std::str::from_utf8(&output.stdout)?.trim().to_string())
        } else {
            Err(anyhow!("Shell::output() failed. cmd: \"{command}\". output: \"{:?}\"", &output))
        }
    }

    /// 0x1535fd0
    #[track_caller]
    pub fn wait_inner(&self) -> Result<()> {
        let Shell { cmd, output } = self;
        let output = *output;
        let word = crate::word::word();
        let out = tmp_path(&format!("shell_rs_out/{word}"));
        ensure_dirs(&out)?;
        let cmd = if cmd.contains("2>&1") {
            cmd
        } else {
            if cmd.starts_with('(') || cmd.ends_with(')') {
                return Err(anyhow!("invalid cmd: {cmd}"));
            }
            if output == Output::Discard {
                &format!("({cmd}) > /dev/null 2>&1")
            } else {
                &format!("({cmd}) > {out} 2>&1 && rm {out}")
            }
        };
        let args = vec!["-c", cmd];
        if output == Output::Capture {
            let _ = crate::build_mode::arguments();
        }
        let status = {
            let mut c = Command::new("/bin/sh");
            c.args(args);
            let mut child = c.spawn().map_err(|e| anyhow!("spawn error {cmd}: {e}"))?;
            let status = child.wait().map_err(|e| anyhow!("wait error {cmd}: {e}"))?;
            status
        };
        #[cfg(not(neg_inline_ok))]
        let ok = status.success();
        #[cfg(neg_inline_ok)]
        if !status.success() {
            return Err(anyhow!("Shell::wait_inner failed, cmd: {cmd}"));
        }
        #[cfg(not(neg_inline_ok))]
        if !ok {
            return Err(anyhow!("Shell::wait_inner failed, cmd: {cmd}"));
        }
        Ok(())
    }
}

/// Further substring searches in this unit keep `str::contains` out of line, as in #115.
pub fn searches(a: &str, b: &str) -> usize {
    (a.contains("2>&1") as usize) + (b.contains(a) as usize) + (a.contains("release") as usize)
}

/// Small step between a caller and `anyhow::format_err`; it is inlined, so the final call goes to `format_err`.
/// A match arm that calls the `#[cold]` function directly gets branch weights that 0x1500e50 does not have.
/// The real form of this step is unknown.
pub fn message(args: std::fmt::Arguments) -> anyhow::Error {
    anyhow::__private::format_err(args)
}
