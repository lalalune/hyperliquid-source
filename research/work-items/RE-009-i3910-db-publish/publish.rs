// Appended to the existing base::fu probe.
use crate::runner::{run, unique, Plan};
pub use crate::marker::touch;

#[track_caller]
#[inline(never)]
pub fn write_bytes_to_file(data: &[u8], path: &str) -> Result<()> {
    let tmp = tmp_path(&format!("fu_write_string_to_file_tmp/{}", unique()));
    std::fs::write(&tmp, data)
        .map_err(|e| anyhow!("write_bytes_to_file {tmp}, {path}: {e}"))?;
    ensure_dirs(path)?;
    mv(&tmp, path)
}

#[inline(never)]
pub fn copy_dir_with_options(src: &str, dst: &str, link: bool) -> Result<()> {
    if !is_dir(src) {
        return Err(crate::err!("copy_dir_with_options {src}"));
    }
    ensure_dirs(dst)?;
    let args = ["cp", if link { "-al" } else { "-R" }, src, dst];
    let command = shlex::try_join(args.iter().copied().filter(|s| !s.trim().is_empty()));
    Plan::copy(command)?.dispatch()
}

#[inline(never)]
pub fn mv(src: &str, dst: &str) -> Result<()> {
    if !Path::new(src).exists() {
        return Err(crate::err!("mv {src}"));
    }
    let args = ["mv", src, dst];
    run(&Plan::from_words(&args, Some(false))?)
}
