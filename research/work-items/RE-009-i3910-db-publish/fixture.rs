//! Only this clean-room probe runs, in a disposable directory supplied by build.sh.
use base::fu::*;
use base::runner::{Plan, RECORDED};
use std::fs;
use std::path::Path;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let root = std::env::args().nth(1).unwrap();
    std::env::set_current_dir(&root).unwrap();
    let take = || std::mem::take(&mut *RECORDED.lock().unwrap());

    fs::write("regular", b"preserve").unwrap();
    touch("regular").unwrap();
    assert!(take().is_empty());
    assert_eq!(fs::read("regular").unwrap(), b"preserve");
    touch("a/b/marker").unwrap();
    assert!(Path::new("a/b").is_dir());
    let stage = format!("{root}/tmp/fu_write_string_to_file_tmp");
    let plan = |command, capture| Plan { command, capture };
    assert_eq!(take(), [plan(format!("mv {stage}/fixture_115_0 a/b/marker"), Some(false))]);
    assert_eq!(fs::read(format!("{stage}/fixture_115_0")).unwrap(), b"");
    write_bytes_to_file(b"height\0\xff", "a/height").unwrap();
    assert_eq!(take(), [plan(format!("mv {stage}/fixture_115_1 a/height"), Some(false))]);
    assert_eq!(fs::read(format!("{stage}/fixture_115_1")).unwrap(), b"height\0\xff");
    assert!(write_bytes_to_file(b"stranded", "regular/child").is_err());
    assert_eq!(fs::read(format!("{stage}/fixture_115_2")).unwrap(), b"stranded");
    assert!(touch("regular/child").is_err());
    assert!(take().is_empty());
    println!("PASS regular-file short circuit, empty marker, binary stage, parent failure ordering");

    fs::create_dir("src space").unwrap();
    for (link, flag) in [(true, "-al"), (false, "-R")] {
        copy_dir_with_options("src space", "copy/dst", link).unwrap();
        assert!(Path::new("copy").is_dir());
        assert_eq!(take(), [plan(format!("cp {flag} 'src space' copy/dst"), None)]);
    }
    assert!(copy_dir_with_options("regular", "bad/dst", true).is_err());
    assert!(copy_dir_with_options("src space", "regular/dst", false).is_err());
    assert!(copy_dir_with_options("src space", "valid/bad\0word", true).is_err());
    assert!(take().is_empty());
    assert!(!Path::new("bad").exists());
    println!("PASS cp -al and -R, quoting, source type, parent failure, NUL rejection");

    assert!(copy_file("absent", "never/dst").is_err());
    assert!(!Path::new("never").exists());
    copy_file("regular", "copy/nested/dst").unwrap();
    assert_eq!(fs::read("copy/nested/dst").unwrap(), b"preserve");
    assert!(copy_file("regular", "regular/dst").is_err());
    println!("PASS source rejection, nested file copy, blocked destination");
}
