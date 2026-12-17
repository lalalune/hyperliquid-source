#![forbid(unsafe_code)]
use anyhow::Result;
use std::{collections::BTreeSet, fs, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// 0x15012c5 and 0x1502205 pass the directory pair by reference into
// the iterator. No use of its contents is established inside 0x150bad0.
fn rows(dir: &str) -> Result<BTreeSet<(String, bool)>> {
    let entries = fs::read_dir(dir)?;
    Ok(entries
        .filter_map(|entry| {
            let _directory = &dir;
            let entry = match entry {
                Ok(entry) => entry,
                Err(_error) => return None,
            };
            let path = entry.path();
            let is_dir = path.is_dir();
            Some((path.to_str()?.to_string(), is_dir))
        })
        .collect())
}

#[inline(never)]
fn directories(dir: &str) -> Result<BTreeSet<String>> {
    Ok(rows(dir)?
        .into_iter()
        .filter(|e| e.1)
        .map(|e| e.0)
        .collect())
}

#[inline(never)]
fn non_directories(dir: &str) -> Result<BTreeSet<String>> {
    Ok(rows(dir)?
        .into_iter()
        .filter(|e| !e.1)
        .map(|e| e.0)
        .collect())
}

fn main() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    let base = std::env::args().nth(1).unwrap();
    fs::create_dir(&base).unwrap();
    let dir = format!("{base}/checkpoint");
    assert!(directories(&dir).is_err());
    fs::create_dir(&dir).unwrap();
    assert!(directories(&dir).unwrap().is_empty());
    assert!(non_directories(&dir).unwrap().is_empty());
    for i in 0..24 {
        fs::create_dir(format!("{dir}/{i}")).unwrap();
    }
    fs::write(format!("{dir}/100"), b"").unwrap();
    symlink("2", format!("{dir}/002")).unwrap();
    symlink("absent", format!("{dir}/101")).unwrap();
    fs::create_dir(Path::new(&dir).join(std::ffi::OsStr::from_bytes(b"bad\xff"))).unwrap();
    let dirs = directories(&dir).unwrap();
    let mut expected = (0..24).map(|n| format!("{dir}/{n}")).collect::<Vec<_>>();
    expected.push(format!("{dir}/002"));
    expected.sort();
    assert_eq!(
        dirs.iter().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    let other = non_directories(&dir).unwrap();
    assert_eq!(
        other.into_iter().collect::<Vec<_>>(),
        [format!("{dir}/100"), format!("{dir}/101")]
    );
    let mut nums = checkpoint_listing::numeric_paths(dirs, &dir, None);
    assert_eq!(nums[2], nums[3]);
    assert_eq!(nums.pop().unwrap(), format!("{dir}/23"));
    for count in [1, 2, 11, 20, 21, 128] {
        let parent = format!("{base}/entries-{count}");
        fs::create_dir(&parent).unwrap();
        let mut directories_expected = Vec::new();
        let mut other_expected = Vec::new();
        for i in (0..count).rev() {
            let first = format!("{parent}/d{i}");
            let second = format!("{parent}/f{i}");
            fs::create_dir(&first).unwrap();
            fs::write(&second, []).unwrap();
            directories_expected.push(first);
            other_expected.push(second);
        }
        directories_expected.sort();
        other_expected.sort();
        assert_eq!(
            directories(&parent)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            directories_expected
        );
        assert_eq!(
            non_directories(&parent)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            other_expected
        );
    }
    println!(
        "listing cardinalities 0/1/2/11/20/21/128, invalid text, symlinks and canonical aliases passed"
    );

    black_box(directories as fn(&str) -> Result<BTreeSet<String>>);
    black_box(non_directories as fn(&str) -> Result<BTreeSet<String>>);
    black_box(anyhow::Error::from as fn(std::io::Error) -> anyhow::Error);
}
