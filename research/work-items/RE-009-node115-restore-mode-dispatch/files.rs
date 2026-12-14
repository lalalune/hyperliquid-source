#![forbid(unsafe_code)]
//! Offline filesystem boundary for the restore probe. Only synthetic
//! directories and regular files are supported. No command execution.
use anyhow::{Result, ensure};
use node115_db::rocks_db::RocksDbShard;
use restore_words::Prepared;
use std::{fs, io::Write, path::Path};

pub fn shard_path(shard: RocksDbShard, dir: &str) -> String {
    format!("{dir}/{shard}")
}
pub fn side(dir: &str) -> String {
    format!("{dir}/lt_hashes.json")
}

fn link_tree(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = target.join(entry.file_name());
        if ty.is_dir() {
            link_tree(&entry.path(), &to)?
        } else {
            ensure!(ty.is_file(), "fixture requires regular files");
            fs::hard_link(entry.path(), to)?;
        }
    }
    Ok(())
}

#[track_caller]
#[inline(never)]
pub fn copy(src: &str, dst: &str, link: bool) -> Result<()> {
    ensure!(hub_ownership::is_dir(src), "copy_dir_with_options {src}");
    hub_ownership::ensure_dirs(dst)?;
    ensure!(link, "expected hard-link mode");
    let plan = Prepared::from_words(&["cp", "-al", src, dst])?;
    std::hint::black_box(plan.statement("/tmp/fixture")?);
    let source = Path::new(src);
    let target = Path::new(dst);
    if target.is_dir() {
        link_tree(source, &target.join(source.file_name().unwrap()))
    } else {
        link_tree(source, target)
    }
}
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    if !Path::new(path).exists() {
        return false;
    }
    match fs::metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(_) => {
            hub_ownership::initialize_build_mode();
            false
        }
    }
}

#[track_caller]
#[inline(never)]
pub fn touch(path: &str) -> Result<()> {
    if !is_file(path) {
        write_file("", path)?;
    }
    Ok(())
}

#[inline(never)]
#[track_caller]
pub fn write_file(bytes: &str, path: &str) -> Result<()> {
    hub_ownership::ensure_dirs(path)?;
    let tmp = Path::new(path).with_extension("tmp");
    let mut file = fs::File::create(&tmp)?;
    file.write_all(bytes.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)?;
    Ok(())
}

#[track_caller]
#[inline(never)]
pub fn copy_file(src: &str, dst: &str) -> Result<()> {
    ensure!(is_file(src), "missing {src}");
    hub_ownership::ensure_dirs(dst)?;
    let mut result = fs::copy(src, dst);
    for delay in [1, 5, 30] {
        if result.is_ok() {
            break;
        }
        // Record the selected retry interval without sleeping.
        std::hint::black_box(delay);
        result = fs::copy(src, dst);
    }
    result?;
    Ok(())
}
