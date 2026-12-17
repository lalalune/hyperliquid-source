#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use anyhow::Result;
use limited_display::LimitedDisplay;
use publish_checkpoint::{Plan, is_dir, run, temp, unique};
use std::path::Path;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn ensure(path: &str) -> Result<()> {
    let dir = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or(path);
    if !is_dir(dir) {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

#[inline(never)]
#[track_caller]
fn write(data: &[u8], path: &str) -> Result<()> {
    let tmp = temp(&format!("fu_write_string_to_file_tmp/{}", unique()));
    std::fs::write(&tmp, data)
        .map_err(|e| anyhow::anyhow!("write_bytes_to_file {tmp}, {path}: {e}"))?;
    ensure(path)?;
    mv(&tmp, path)
}

#[inline(never)]
fn mv(src: &str, dst: &str) -> Result<()> {
    if !Path::new(src).exists() {
        return Err(anyhow::Error::msg(format!(
            "{}",
            LimitedDisplay(format_args!("mv {src}"))
        )));
    }
    let args = ["mv", src, dst];
    run(&Plan::from_words(&args, Some(false))?)
}

fn main() {
    use publish_checkpoint::{FIXTURE, take_plan};
    use std::{fs, hint::black_box};
    let root = std::env::args().nth(1).unwrap();
    fs::create_dir(&root).unwrap();
    FIXTURE.set(root.clone()).unwrap();

    let make = black_box(anyhow::__private::format_err as fn(std::fmt::Arguments) -> anyhow::Error);
    assert_eq!(make(format_args!("publish")).to_string(), "publish");
    let cause: Box<dyn std::error::Error> = Box::new(std::io::Error::from_raw_os_error(2));
    drop(black_box(cause));

    let ensure = black_box(ensure as fn(&str) -> Result<()>);
    let write = black_box(write as fn(&[u8], &str) -> Result<()>);
    let mv = black_box(mv as fn(&str, &str) -> Result<()>);
    let id = "12_34_4294967295";
    let src = format!("{root}/tmp/fu_write_string_to_file_tmp/{id}");
    let dst = format!("{root}/user's data/lt_hashes.json");
    let expected = format!("mv '{src}' \"{dst}\"");
    let error = mv(&src, &dst).unwrap_err();
    assert_eq!(error.to_string(), format!("mv {src}"));
    let long = "é".repeat(5100);
    assert_eq!(
        mv(&long, &dst).unwrap_err().to_string(),
        format!("mv {}[...]", "é".repeat(4998))
    );
    assert!(take_plan().is_none());
    let dir = Path::new(&src).parent().unwrap();
    fs::create_dir_all(dir).unwrap();
    fs::create_dir(&src).unwrap();
    let error = write(b"bad", &dst).unwrap_err().to_string();
    assert!(error.starts_with(&format!("write_bytes_to_file {src}, {dst}: ")));
    assert!(!Path::new(&dst).parent().unwrap().exists());
    assert!(take_plan().is_none());
    fs::remove_dir(&src).unwrap();
    let blocked = format!("{root}/blocked");
    fs::write(&blocked, b"file").unwrap();
    let leaf = format!("{blocked}/height");
    let error = write(b"42", &leaf).unwrap_err().to_string();
    assert!(error.starts_with(&format!("ensure_dirs {blocked}: ")));
    assert_eq!(fs::read(&src).unwrap(), b"42");
    assert!(take_plan().is_none());
    assert_eq!(ensure(&leaf).unwrap_err().to_string(), error);
    write(b"\x00\xff", &dst).unwrap();
    assert_eq!(fs::read(&src).unwrap(), b"\x00\xff");
    assert!(Path::new(&dst).parent().unwrap().is_dir());
    assert_eq!(take_plan().unwrap(), expected);
    assert!(!Path::new(&dst).exists());
    mv(&src, " \t ").unwrap();
    assert_eq!(take_plan().unwrap(), format!("mv '{src}'"));
    assert!(mv(&src, "bad\0name").is_err());
    assert!(take_plan().is_none());
    write(&[], &dst).unwrap();
    assert_eq!(fs::metadata(&src).unwrap().len(), 0);
    assert_eq!(take_plan().unwrap(), expected);
    println!(
        "Checked missing and overlong source, write and parent errors, binary and empty writes, quoting, blank and NUL destinations"
    );
}
