
// RE-009-i3910-copy-file: appended to the RE-009-node115-file-utils base::fu source.
// 0x1505de0: source check, inlined ensure_dirs (0x15020f0), copy through sleep_retry
// (0x15612a0) with the delay slice at 0x465a18.
pub fn copy_file(src: &str, dst: &str) -> Result<()> {
    if !is_file(src) {
        return Err(crate::err!("copy_file: source file {src} doesn't exist"));
    }
    ensure_dirs(dst)?;
    crate::sleep_retry::sleep_retry(
        || Ok(std::fs::copy(src, dst)?),
        "copy_file",
        Some(&[
            crate::sleep_retry::Duration(1.0),
            crate::sleep_retry::Duration(5.0),
            crate::sleep_retry::Duration(30.0),
        ]),
    )?;
    Ok(())
}
