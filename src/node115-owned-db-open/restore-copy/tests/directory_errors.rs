use node115_restore_copy::{prepare_checkpoint_copy, prepare_first_copy};
use std::{fs, io, process};

#[test]
fn directory_errors_identify_the_failed_directory_in_copy_order() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("copy-errors-{}", process::id()));
    fs::create_dir(&root)?;
    let selected = root.join("historical");
    let blocker = root.join("blocked home");
    fs::write(&blocker, b"keep")?;

    // The live home is prepared before source validation. The second
    // copy checks the source before preparing the checkpoint parent.
    let live = prepare_first_copy(&selected, &blocker).unwrap_err();
    let missing = prepare_checkpoint_copy(&selected, &blocker).unwrap_err();
    assert_eq!(missing.kind(), io::ErrorKind::NotADirectory);

    fs::create_dir_all(selected.join("EvmState"))?;
    let checkpoint = prepare_checkpoint_copy(&selected, &blocker).unwrap_err();
    assert_eq!(fs::read(&blocker)?, b"keep");
    let cause = fs::create_dir_all(&blocker).unwrap_err();
    fs::remove_dir_all(&root)?;
    assert_eq!(live.kind(), cause.kind());
    assert_eq!(checkpoint.kind(), cause.kind());
    let expected = format!("ensure_dirs {}: {cause}", blocker.display());
    assert_eq!(
        [live.to_string(), checkpoint.to_string()],
        [expected.clone(), expected]
    );
    for error in [live, checkpoint] {
        let original = std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<io::Error>())
            .expect("directory creation error must remain inspectable");
        assert_eq!(original.kind(), cause.kind());
        assert_eq!(original.to_string(), cause.to_string());
        assert_eq!(original.raw_os_error(), cause.raw_os_error());
        assert_eq!(error.raw_os_error(), None);
    }
    Ok(())
}
