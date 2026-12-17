#![forbid(unsafe_code)]
#[track_caller]
#[inline(never)]
pub fn write_file(bytes: &[u8], path: &str) -> anyhow::Result<()> {
    use std::{fs, io::Write, path::Path};
    let tmp = Path::new(path).with_extension("tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)?;
    Ok(())
}
