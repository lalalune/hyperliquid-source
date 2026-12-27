#![forbid(unsafe_code)]
use base::{fu::find, listing};
use node115_base::file_age::FileOrDirectory;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::{Duration, SystemTime};

fn directory(name: &str) -> String {
    let path = Path::new(&std::env::var("LIST_TEST_DIR").unwrap()).join(name);
    fs::create_dir(&path).unwrap();
    path.into_os_string().into_string().unwrap()
}

fn file(path: &str) {
    File::create_new(path).unwrap();
}

fn supply(dir: &str, text: anyhow::Result<String>) {
    roots::supply(shlex::try_join(["find", dir]).unwrap(), text);
}

fn check(dir: &str, input: String, expected: BTreeSet<String>) {
    assert_eq!(listing::regular_files(Ok(input.clone())), expected);
    supply(dir, Ok(input));
    assert_eq!(find(dir), expected);
}

#[test]
fn nondirectory_skips_the_command() {
    let dir = directory("bypass");
    let path = format!("{dir}/file");
    assert!(find(&path).is_empty());
    file(&path);
    assert!(find(&path).is_empty());
}

#[test]
fn empty_and_error_are_empty_sets() {
    let dir = directory("empty");
    supply(&dir, Err(anyhow::anyhow!("synthetic command error")));
    assert!(find(&dir).is_empty());
    check(&dir, String::new(), BTreeSet::new());
}

#[test]
fn regular_paths_follow_links_and_keep_distinct_spellings() {
    let dir = directory("with spaces");
    let path = format!("{dir}/σ");
    file(&path);
    let alias = format!("{dir}/alias");
    let dangling = format!("{dir}/dangling");
    let subdirectory = format!("{dir}/other");
    symlink(&path, &alias).unwrap();
    symlink(format!("{dir}/missing"), &dangling).unwrap();
    fs::create_dir(&subdirectory).unwrap();
    let input = format!("{dir}\n{dangling}\n{alias}\n{path}\n{subdirectory}\n{alias}\n");
    check(&dir, input, BTreeSet::from([path, alias]));
}

#[test]
fn only_lf_separates_paths() {
    let dir = directory("split");
    let plain = format!("{dir}/a");
    let cr = format!("{plain}\r");
    let space = format!("{dir}/x ");
    file(&plain);
    file(&cr);
    file(&space);
    let input = format!("\n{plain}\r\n{space}\n{dir}/missing");
    check(&dir, input, BTreeSet::from([cr, space]));
}

#[test]
fn allocation_and_sort_boundaries() {
    let dir = directory("sizes");
    let all: Vec<_> = (0..513)
        .map(|i| {
            let path = format!("{dir}/{i:04}");
            file(&path);
            path
        })
        .collect();
    for n in [1, 3, 4, 5, 8, 9, 11, 12, 19, 20, 21, 22, 48, 512, 513] {
        let paths = &all[..n];
        let text = paths.iter().rev().cloned().collect::<Vec<_>>().join("\n");
        check(&dir, text, paths.iter().cloned().collect());
    }
    let repeated = all.iter().cycle().take(1027).cloned().collect::<Vec<_>>();
    check(&dir, repeated.join("\n"), all.into_iter().collect());
}

#[test]
fn age_excludes_directory_until_fallback() {
    let dir = directory("age");
    let path = format!("{dir}/entry");
    let old = SystemTime::now() - Duration::from_secs(86_400);
    File::create_new(&path).unwrap().set_modified(old).unwrap();
    let input = FileOrDirectory::Directory(dir.clone());
    supply(&dir, Ok(format!("{dir}\n{path}")));
    assert!(input.age_with_listing(find).unwrap() >= 86_399.0);
    supply(&dir, Ok(dir.clone()));
    assert!(input.age_with_listing(find).unwrap() < 3600.0);
    supply(&dir, Err(anyhow::anyhow!("synthetic listing failure")));
    assert!(input.age_with_listing(find).unwrap() < 3600.0);
}
