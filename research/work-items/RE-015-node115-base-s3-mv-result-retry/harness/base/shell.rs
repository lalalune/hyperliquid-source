use crate::fu::{ensure_dirs, tmp_path};
use crate::sleep_retry::sleep_retry;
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

/// Shared by 0x154a8a0 and, with explicit delays, by the curl handoff. It takes the `Result` of `Shell::new`
/// and unwraps it itself: the command text is then dead before the `Shell` it keeps gets its stack slot.
#[cfg(not(any(neg_match, neg_method)))]
pub fn wait_retry(shell: Result<Shell>, times: Option<&[f64]>) -> Result<()> {
    let shell = shell?;
    sleep_retry(|| shell.wait_inner(), "shell::wait_retry", times)
}
#[cfg(neg_match)]
pub fn wait_retry(shell: Result<Shell>, times: Option<&[f64]>) -> Result<()> {
    match shell {
        Ok(shell) => sleep_retry(|| shell.wait_inner(), "shell::wait_retry", times),
        Err(error) => Err(error),
    }
}
#[cfg(neg_method)]
pub fn wait_retry(shell: Shell, times: Option<&[f64]>) -> Result<()> {
    sleep_retry(|| shell.wait_inner(), "shell::wait_retry", times)
}

/// Stand-in for 0x154abf0.
#[inline(never)]
pub fn aws_profile() -> Option<String> {
    std::env::args().nth(3)
}

/// 0x154a8a0
#[inline(never)]
pub fn s3_mv(src: &str, dst: &str) -> Result<()> {
    if aws_profile().is_none() {
        return Ok(());
    }
    #[cfg(not(any(neg_method, neg_split)))]
    return wait_retry(Shell::new(shlex::try_join(["aws", "s3", "mv", src, dst].iter().copied())), None);
    #[cfg(neg_method)]
    return wait_retry(Shell::new(shlex::try_join(["aws", "s3", "mv", src, dst].iter().copied()))?, None);
    #[cfg(neg_split)]
    {
        let shell = Shell::new(shlex::try_join(["aws", "s3", "mv", src, dst].iter().copied()));
        wait_retry(shell, None)
    }
}

/// Second user of the retry loop with explicit delays, so that the loop is not specialised for `None`.
#[inline(never)]
pub fn second_retry(cmd: String) -> Result<()> {
    let shell = Shell { cmd, output: Output::Capture };
    #[cfg(not(neg_method))]
    let shell = Ok(shell);
    wait_retry(shell, Some(&[1.0, 3.0, 10.0]))
}

/// Further substring searches in this unit keep `str::contains` out of line, as in #115.
pub fn searches(a: &str, b: &str) -> usize {
    (a.contains("2>&1") as usize) + (b.contains(a) as usize) + (a.contains("release") as usize)
}
