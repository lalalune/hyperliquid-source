use node115_abci::checkpoint_compression::{AlreadyCompressed, Lz4Preflight, preflight};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hl115-checkpoint-lz4-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn exact_suffix_and_regular_output_gate() {
    let root = Scratch::new();
    let source = root.0.join("checkpoint.LZ4");
    let output = root.0.join("checkpoint.LZ4.lz4");
    fs::write(&source, b"input").unwrap();
    fs::write(&output, b"old").unwrap();
    assert_eq!(preflight(&output, false).unwrap_err(), AlreadyCompressed);
    let Lz4Preflight::RemoveRegularOutput(pending) = preflight(&source, false).unwrap() else {
        panic!("existing regular destination must go through preparation");
    };
    assert_eq!(pending.output(), output);
    let refusal = io::Error::from(io::ErrorKind::PermissionDenied);
    assert_eq!(
        pending.after_unlink(Err(refusal)).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(fs::read(&output).unwrap(), b"old");
    fs::remove_file(&output).unwrap();
    fs::create_dir(&output).unwrap();

    let Lz4Preflight::Ready(ready) = preflight(&source, true).unwrap() else {
        panic!("directory is not eligible for removal");
    };
    let command = ready.command();
    assert_eq!(command.get_program(), "lz4");
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            std::ffi::OsStr::new("-q"),
            std::ffi::OsStr::new("-9"),
            std::ffi::OsStr::new("--rm"),
            source.as_os_str(),
            output.as_os_str(),
        ]
    );
    assert!(output.is_dir());
    assert!(source.is_file());
}

#[test]
#[ignore = "explicit host LZ4 test on synthetic files: lz4 must be on PATH"]
fn real_checkpoint_roundtrip_requires_preflight_and_returns_output_only_on_success() {
    let root = Scratch::new();
    let source = root.0.join("local checkpoint.rmp");
    let output = root.0.join("local checkpoint.rmp.lz4");
    let content = b"synthetic MessagePack content".repeat(5000);
    fs::write(&source, &content).unwrap();
    fs::write(&output, b"stale output").unwrap();

    let without_preparation = Command::new("lz4")
        .args(["-q", "-9"])
        .arg(&source)
        .arg(&output)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!without_preparation.status.success());
    assert_eq!(fs::read(&output).unwrap(), b"stale output");

    let Lz4Preflight::RemoveRegularOutput(pending) = preflight(&source, false).unwrap() else {
        panic!("expected regular output");
    };
    let ready = pending.after_unlink(fs::remove_file(&output)).unwrap();
    let status = ready
        .command()
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .status;
    let archive = ready.finish(status).unwrap();
    assert_eq!(archive, output);
    let decoded = Command::new("lz4")
        .args(["-dq", "-c"])
        .arg(&archive)
        .output()
        .unwrap();
    assert!(decoded.status.success());
    assert_eq!(decoded.stdout, content);
    assert_eq!(fs::read(&source).unwrap(), content);
    println!(
        "{} synthetic bytes round-trip after regular-output preparation",
        content.len()
    );

    fs::remove_file(&archive).unwrap();
    fs::create_dir(&output).unwrap();
    let Lz4Preflight::Ready(ready) = preflight(&source, false).unwrap() else {
        panic!("directory must be preserved");
    };
    let status = ready
        .command()
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .status;
    assert!(ready.finish(status).is_err());
    assert!(output.is_dir());
    println!("directory preserved; unsuccessful LZ4 returned no output path");
}
