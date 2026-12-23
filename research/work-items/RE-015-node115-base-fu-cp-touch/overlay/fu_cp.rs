// RE-015-node115-base-fu-cp-touch: appended to the RE-009-node115-tmp-path base::fu source. MIT.
// 0x15024a0 write_bytes_to_file is only a stand-in here (track_caller, kept out of line, as #115
// calls it through the GOT slot 0x64e09e8); its own body is not compared.
#[inline(never)]
#[track_caller]
pub fn write_bytes_to_file(bytes: &[u8], path: &str) -> Result<()> {
    let loc = std::panic::Location::caller();
    std::fs::write(path, bytes).map_err(|e| anyhow!("write_bytes_to_file {path} {loc}: {e}"))
}

// 0x15028f0 (reached through GOT 0x64e0a18): "cp" with "-al" or "-R" (strings 0x465a05..0x465a0c).
pub fn cp(src: &str, dst: &str, hard_link: bool) -> Result<()> {
    if !is_dir(src) {
        return Err(crate::err!("copy_dir_with_options {src}"));
    }
    ensure_dirs(dst)?;
    let flag = if hard_link { "-al" } else { "-R" };
    let sh = sh!("cp", flag, src, dst);
    let r = sh.run();
    r
}

// 0x1505a50 (reached through GOT 0x64e09e0; callers pass the Location in rdx).
#[track_caller]
pub fn touch(path: &str) -> Result<()> {
    if is_file(path) {
        return Ok(());
    }
    ensure_dirs(path)?;
    write_bytes_to_file(&[], path)
}
