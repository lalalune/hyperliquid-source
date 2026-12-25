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
    #[cfg_attr(feature = "neg_inline_new", inline)]
    pub fn new(cmd: Result<String, shlex::QuoteError>) -> Result<Self> {
        Ok(Self { cmd: cmd?, output: Output::Capture })
    }

    #[inline]
    pub fn from_words(words: &[&str], output: Output) -> Result<Self> {
        let cmd = shlex::try_join(words.iter().copied().filter(|s| !s.trim().is_empty()))?;
        Ok(Self { cmd, output })
    }

    #[track_caller]
    pub fn run_ref(&self) -> Result<()> {
        self.wait_inner()
    }

    #[track_caller]
    pub fn run(self) -> Result<()> {
        self.wait_inner()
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
        #[cfg(not(feature = "neg_inline_ok"))]
        let ok = status.success();
        #[cfg(feature = "neg_inline_ok")]
        if !status.success() {
            return Err(anyhow!("Shell::wait_inner failed, cmd: {cmd}"));
        }
        #[cfg(not(feature = "neg_inline_ok"))]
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
