#![cfg(unix)]

use node115_base::listing::{output_text, regular_files};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::{fs::symlink, process::ExitStatusExt};
use std::process::{ExitStatus, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn result(code: i32, bytes: &[u8]) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: bytes.to_vec(),
        stderr: vec![0xff],
    }
}

#[test]
fn output_failure_precedes_utf8_and_trimming() {
    let error = io::Error::other("unavailable");
    let decoded = output_text("example".into(), Err(error));
    assert_eq!(
        decoded.unwrap_err().to_string(),
        "output error example: unavailable"
    );
    let failed = result(3, &[0xff]);
    let expected = format!("Shell::output() failed. cmd: \"example\". output: \"{failed:?}\"");
    let decoded = output_text("example".into(), Ok(failed));
    assert_eq!(decoded.unwrap_err().to_string(), expected);
    let invalid = output_text("example".into(), Ok(result(0, &[0xff])));
    assert!(invalid.unwrap_err().is::<std::str::Utf8Error>());
    let decoded = output_text(
        "example".into(),
        Ok(result(0, "\tA \n B\u{3000}".as_bytes())),
    );
    assert_eq!(decoded.unwrap(), "A \n B");
    assert!(regular_files(Err(anyhow::anyhow!("failed listing"))).is_empty());
}

#[test]
fn split_on_lf_and_keep_unique_regular_paths_including_symlinks() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("listing-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = dir.to_str().unwrap();
    let path = format!("{dir}/a");
    let link = format!("{dir}/b");
    let cr = format!("{dir}/c\r");
    fs::write(&path, b"").unwrap();
    fs::write(&cr, b"").unwrap();
    symlink(&path, &link).unwrap();
    let data = format!("{dir}\n{link}\n{dir}/missing\n{cr}\n{path}\n{link}\n");
    let decoded = output_text("example".into(), Ok(result(0, data.as_bytes())));
    assert_eq!(regular_files(decoded), BTreeSet::from([path, link, cr]));
    fs::remove_dir_all(dir).unwrap();
}
