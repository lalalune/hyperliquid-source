use anyhow::Result;
use std::process::Command;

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
    pub fn new(cmd: Result<String, shlex::QuoteError>) -> Result<Self> {
        Ok(Self { cmd: cmd?, output: Output::Capture })
    }

    #[inline(never)]
    pub fn output(self) -> Result<String> {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(&self.cmd);
        let o = c.output()?;
        if !o.status.success() {
            return Err(crate::err!("bad status {} {}", o.status, self.cmd));
        }
        Ok(String::from_utf8(o.stdout)?)
    }
}
