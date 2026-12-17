//! Exercise the reconstructed writer in a child test process with an isolated period.
use node115_base::record_writer::{RecordWriter, ensure_dirs};
use node115_base::time::NaiveDateTime;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn prepare_append_and_strict_flush() {
    const CHILD: &str = "NODE115_BASE_RECORD_WRITER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "prepare_append_and_strict_flush", "--nocapture"])
            .env(CHILD, "1")
            .env("LINER_FLUSH_PERIOD", "60")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("record-writer-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("new/sub/file");
    let mut stream = RecordWriter::open(path.to_str().unwrap().to_owned());
    assert!(path.parent().unwrap().is_dir());
    assert!(!path.exists());

    let at = |s| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").unwrap();
    let t = at("2024-02-29 23:59:00");
    stream.write_record(&t, b"first");
    assert_eq!(fs::read(&path).unwrap(), b"first");
    stream.write_record(&at("2024-03-01 00:00:00"), b"second\n");
    stream.write_record(&t, b"rollback");
    assert_eq!(fs::read(&path).unwrap(), b"first");
    stream.write_record(&at("2024-03-01 00:00:00.000000001"), b"\0last");
    assert_eq!(fs::read(&path).unwrap(), b"firstsecond\nrollback\0last");
    drop(stream);

    let mut reopened = RecordWriter::open(path.to_str().unwrap().to_owned());
    let oversized = vec![b'x'; 0x4001];
    reopened.write_record(&t, &oversized);
    assert!(fs::read(&path).unwrap().ends_with(&oversized));
    drop(reopened);

    let invalid = path.join("child");
    let error = ensure_dirs(invalid.to_str().unwrap()).unwrap_err();
    let cause = fs::create_dir_all(&path).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("ensure_dirs {}: {cause}", path.display())
    );
    assert!(fs::read(&path).unwrap().ends_with(&oversized));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rejected_period_never_opens_the_destination() {
    const CHILD: &str = "NODE115_BASE_INVALID_PERIOD";
    if std::env::var_os(CHILD).is_none() {
        for setting in ["bad", "-1", "NaN"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rejected_period_never_opens_the_destination",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("LINER_FLUSH_PERIOD", setting)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{setting} {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        }
        return;
    }

    let root = std::env::temp_dir().join(format!("period-error-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for name in ["initial", "poisoned"] {
        let path = root.join(name).join("log");
        let result = std::panic::catch_unwind(|| RecordWriter::open(path.to_str().unwrap().into()));
        let created = path.exists();
        assert!(result.is_err());
        assert!(path.parent().unwrap().is_dir());
        if created {
            fs::remove_dir_all(&root).unwrap();
            panic!("unwinding the {name} failure opened the file");
        }
    }
    fs::remove_dir_all(root).unwrap();
}
