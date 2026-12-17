use node115_db::rocks_db::current::{current_manifest, write_checkpoint_current};
use std::{fs, io, time::SystemTime};

#[test]
fn checkpoint_replaces_current_with_the_captured_descriptor() -> io::Result<()> {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("checkpoint-current-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir)?;
    let current = dir.join("CURRENT");
    let other = dir.join("MANIFEST-999999");
    fs::write(&other, b"unrelated descriptor")?;

    // The second write must discard every byte of the longer first pointer.
    for (number, expected) in [
        (u64::MAX, "MANIFEST-18446744073709551615\n"),
        (7, "MANIFEST-000007\n"),
        (999_999, "MANIFEST-999999\n"),
        (1_000_000, "MANIFEST-1000000\n"),
    ] {
        write_checkpoint_current(&dir, number)?;
        let bytes = fs::read(&current)?;
        assert_eq!(bytes, expected.as_bytes());
        assert_eq!(current_manifest(&bytes).unwrap().number, number);
    }
    assert_eq!(fs::read(&other)?, b"unrelated descriptor");
    assert_eq!(fs::read_dir(&dir)?.count(), 2);

    fs::remove_file(&current)?;
    fs::create_dir(&current)?;
    assert_eq!(
        write_checkpoint_current(&dir, 7).unwrap_err().kind(),
        io::ErrorKind::IsADirectory
    );
    fs::remove_dir_all(dir)
}
