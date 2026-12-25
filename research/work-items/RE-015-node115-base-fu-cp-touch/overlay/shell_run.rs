    // RE-015: Shell::run takes self and calls the out-of-line run_ref (0x1535fd0 stand-in).
    pub fn run(self) -> Result<()> {
        self.run_ref()
    }

    #[inline(never)]
    pub fn run_ref(&self) -> Result<()> {
        let o = Command::new("/bin/sh").arg("-c").arg(&self.cmd).status()?;
        if !o.success() {
            return Err(crate::err!("bad status {} {}", o, self.cmd));
        }
        Ok(())
    }

