//! The runner 0x1535fd0 with output tags 1 and 2 (template 0x466ac0).
//! See research/work-items/RE-009-i3910-shell-runner-capture-tags.
use node115_db::db_home::publish::{
    OutputTag, Staging, capture_wrapped, discard_wrapped, run_with_output,
};
use std::{
    cell::Cell,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tree() -> Tree {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "shell-capture-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    Tree(root)
}

fn sh(script: &str) -> Command {
    let mut command = Command::new("sh");
    command.arg("-c").arg(script);
    command
}

#[test]
fn template_names_the_output_twice_unquoted() {
    assert_eq!(
        capture_wrapped("cp -al /a /b", "/h/tmp/shell_rs_out/n").as_deref(),
        Ok("(cp -al /a /b) > /h/tmp/shell_rs_out/n 2>&1 && rm /h/tmp/shell_rs_out/n")
    );
    // str Display (0x1531e10) does not quote the path.
    assert_eq!(
        capture_wrapped("x", "/a b/o").as_deref(),
        Ok("(x) > /a b/o 2>&1 && rm /a b/o")
    );
}

#[test]
fn redirection_and_parenthesis_checks_precede_the_tag() {
    for text in ["a 2>&1", "(a) 2>&1", "'2>&1'"] {
        assert_eq!(capture_wrapped(text, "/o").as_deref(), Ok(text));
        assert_eq!(discard_wrapped(text).as_deref(), Ok(text));
    }
    for text in ["(a", "a)", "()"] {
        let refused = Err(format!("invalid cmd: {text}"));
        assert_eq!(capture_wrapped(text, "/o"), refused);
        assert_eq!(discard_wrapped(text), refused);
    }
}

#[test]
fn success_removes_the_output() -> io::Result<()> {
    let root = tree();
    let base = root.0.to_str().unwrap().to_owned();
    let out = format!("{base}/tmp/shell_rs_out/n1");
    for tag in [OutputTag::Capture, OutputTag::CaptureForcingBuildMode] {
        let mut staging = Staging::new(base.clone()).with_names(|| "n1".to_owned());
        staging.run_tagged(sh("echo kept; echo err >&2"), tag)?;
        assert!(!Path::new(&out).exists(), "{tag:?}");
        assert!(Path::new(&out).parent().unwrap().is_dir());
    }
    Ok(())
}

#[test]
fn failure_keeps_stdout_and_stderr_in_the_output() {
    let root = tree();
    let base = root.0.to_str().unwrap().to_owned();
    let out = format!("{base}/tmp/shell_rs_out/n2");
    let mut staging = Staging::new(base.clone()).with_names(|| "n2".to_owned());
    let error = staging
        .run_tagged(sh("echo out; echo err >&2; exit 3"), OutputTag::Capture)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "Shell::wait_inner failed, cmd: (sh -c 'echo out; echo err >&2; exit 3') > {out} 2>&1 && rm {out}"
        )
    );
    assert_eq!(fs::read_to_string(&out).unwrap(), "out\nerr\n");
}

#[test]
fn discard_tag_prepares_but_never_writes_the_output() {
    let root = tree();
    let base = root.0.to_str().unwrap().to_owned();
    let dir = root.0.join("tmp/shell_rs_out");
    let mut staging = Staging::new(base).with_names(|| "n3".to_owned());
    let error = staging
        .run_tagged(sh("echo out; exit 1"), OutputTag::Discard)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Shell::wait_inner failed, cmd: (sh -c 'echo out; exit 1') > /dev/null 2>&1"
    );
    assert!(dir.is_dir());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

/// Only tag 2 forces build_mode, after wrapping and before the spawn.
#[test]
fn only_tag_two_forces_build_mode_before_the_spawn() {
    let root = tree();
    let out = root.0.join("o");
    let out_text = out.to_str().unwrap();
    for (tag, expected) in [
        (OutputTag::Discard, 0),
        (OutputTag::Capture, 0),
        (OutputTag::CaptureForcingBuildMode, 1),
    ] {
        let calls = Cell::new(0);
        let spawned_first = Cell::new(false);
        run_with_output(sh("true"), out_text, tag, || {
            calls.set(calls.get() + 1);
            spawned_first.set(out.exists());
        })
        .unwrap();
        assert_eq!(calls.get(), expected, "{tag:?}");
        assert!(!spawned_first.get());
    }
    // shlex quotes `(` (0x5c67050), so rendered text never reaches the
    // `invalid cmd` branch; capture_wrapped covers that branch directly.
}

#[test]
fn output_parent_failure_is_returned_before_any_command() {
    let root = tree();
    // A file at {base}/tmp blocks the preferred parent. The `/tmp/` fallback
    // embeds the base, so block it as well.
    fs::write(root.0.join("tmp"), b"").unwrap();
    let base = root.0.to_str().unwrap().to_owned();
    let fallback_tmp = PathBuf::from(format!("/tmp/{base}/tmp"));
    fs::create_dir_all(fallback_tmp.parent().unwrap()).unwrap();
    fs::write(&fallback_tmp, b"").unwrap();
    let marker = root.0.join("ran");
    let mut staging = Staging::new(base.clone()).with_names(|| "n4".to_owned());
    let error = staging
        .run_tagged(
            sh(&format!("touch {}", marker.display())),
            OutputTag::CaptureForcingBuildMode,
        )
        .unwrap_err();
    let _ = fs::remove_dir_all(format!("/tmp/{base}"));
    assert!(
        error
            .to_string()
            .starts_with(&format!("ensure_dirs {base}/tmp/shell_rs_out: "))
    );
    assert!(!marker.exists());
}
