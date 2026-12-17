use std::fs;
use std::hint::black_box;
use std::os::unix::fs::MetadataExt;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn same_file(a: &str, b: &str) -> anyhow::Result<bool> {
    let a = fs::metadata(a)?;
    let b = fs::metadata(b)?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Makes `dst` a hard link to `src` by renaming a temporary link over it.
/// A failed metadata lookup is dropped and treated as "not the same file".
pub fn hard_link_and_replace(src: &str, dst: &str) -> anyhow::Result<()> {
    if same_file(src, dst).unwrap_or(false) {
        return Ok(());
    }
    let temporary = base::temporary_path(&format!("utils_hard_link_and_replace/{}", base::unique_name()));
    fs::hard_link(src, &temporary)?;
    base::create_parent(dst)?;
    base::rename(&temporary, dst)
}

/// A second user keeps the `io::Error` conversion out of line.
#[inline(never)]
fn second_user(path: &str) -> anyhow::Result<()> {
    fs::remove_file(path)?;
    fs::create_dir(path)?;
    Ok(())
}

fn main() {
    let path = black_box("a");
    let _ = black_box(second_user(path));
    let link: fn(&str, &str) -> anyhow::Result<()> = hard_link_and_replace;
    let _ = black_box(black_box(link)(path, path));
}
