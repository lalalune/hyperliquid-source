// RE-001-node115-p06-zip-inner overlay, appended to base/src/fu.rs. MIT.
// Stand-in for 0x1535fd0 (the shell runner taking the prepared command by reference).
#[inline(never)]
pub fn n115_1535fd0(s: &crate::shell::Shell) -> Result<()> {
    if std::hint::black_box(s.cmd.len()) == 0 {
        return Err(anyhow!("run"));
    }
    Ok(())
}

pub const LZ4_EXT: &str = ".lz4";

#[derive(Debug, Clone, Copy)]
pub struct ZipInnerArgs {
    pub silent: bool,
    pub remove_orig: bool,
}

// 0x1505f90: compress src to src.lz4 with the lz4 command line, through the shared shell runner 0x1535fd0.
#[inline(never)]
pub fn zip_inner(src: &str, args: ZipInnerArgs) -> Result<String> {
    if src.ends_with(LZ4_EXT) {
        return Err(crate::err!("zip_inner: {src}"));
    }
    let dst = format!("{src}{LZ4_EXT}");
    remove_file_if_exists(&dst)?;
    let rm = if args.remove_orig { "--rm" } else { "" };
    let mut shell = crate::shell::Shell {
        cmd: format!(
            "lz4 -q -9 {} {} {}",
            rm,
            shlex::try_quote(src).map_err(|e| anyhow!("zip_inner {src}: {e}"))?,
            shlex::try_quote(&dst).map_err(|e| anyhow!("zip_inner {dst}: {e}"))?
        ),
        output: crate::shell::Output::Capture,
    };
    if args.silent {
        shell.output = crate::shell::Output::Discard;
    }
    run_owned(shell)?;
    Ok(dst)
}

// The Shell is moved into this helper; after MIR inlining it has no storage markers (see README).
#[inline]
pub fn run_owned(shell: crate::shell::Shell) -> Result<()> {
    let r = n115_1535fd0(&shell);
    drop(shell);
    r
}
