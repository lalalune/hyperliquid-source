use node115_db::rocks_db::current::{
    current_manifest, stage_checkpoint_manifest, write_checkpoint_current,
};
use std::{fs, io, path::PathBuf, time::SystemTime};

fn scratch() -> io::Result<PathBuf> {
    let nonce = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("checkpoint-current-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir)?;
    Ok(dir)
}

#[test]
fn checkpoint_replaces_current_with_the_captured_descriptor() -> io::Result<()> {
    let dir = scratch()?;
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

#[test]
fn stages_the_selected_prefix_and_current_in_the_same_private_directory() -> io::Result<()> {
    let dir = scratch()?;
    let source = dir.join("live");
    fs::create_dir(&source)?;
    // The live pointer has advanced since the selection. The descriptor grew too.
    fs::write(source.join("CURRENT"), b"MANIFEST-000008\n")?;
    let descriptor = source.join("MANIFEST-000007");
    let mut bytes: Vec<u8> = (0..=255).cycle().take(4096).collect();
    bytes.extend_from_slice(b"newedit");
    fs::write(&descriptor, &bytes)?;

    for size in [1, 4095, 4096, 4097, 4103, 0] {
        let shard = dir.join("EvmState");
        let private =
            stage_checkpoint_manifest(&source, &format!("{}///", shard.display()), 7, size)?;
        assert_eq!(private, dir.join("EvmState.tmp"));
        assert!(!shard.exists());
        let pointer = fs::read(private.join("CURRENT"))?;
        assert_eq!(pointer, b"MANIFEST-000007\n");
        let copied = private.join(current_manifest(&pointer).unwrap().basename);
        let end = if size == 0 {
            bytes.len()
        } else {
            size as usize
        };
        let actual = fs::read(copied)?;
        assert_eq!(actual.len(), end, "selected {size}");
        assert_eq!(actual, bytes[..end]);
        fs::remove_dir_all(private)?;
    }
    assert_eq!(fs::read(descriptor)?, bytes);
    fs::remove_dir_all(dir)
}

#[test]
fn a_short_descriptor_stops_before_current() -> io::Result<()> {
    let dir = scratch()?;
    let shard = dir.join("EvmState");
    let private = dir.join("EvmState.tmp");
    fs::write(dir.join("MANIFEST-000007"), [42; 4096])?;
    let shard_path = shard.to_str().unwrap();
    let error = stage_checkpoint_manifest(&dir, shard_path, 7, 4097).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "file too small");
    assert!(!private.join("CURRENT").exists());
    assert!(!shard.exists());
    fs::remove_dir_all(dir)
}
