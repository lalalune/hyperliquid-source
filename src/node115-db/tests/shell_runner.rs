//! The runner 0x1535fd0 with output tag 0, as the move 0x1502da0 calls it.
//! See research/work-items/RE-012-i3929-send-slack-alert-move-failure.
use node115_db::db_home::publish::{
    STAGING_DIR, Staging, discard_wrapped, rendered_text, rendered_words, run_discarding,
};
use std::{
    fs, io,
    path::PathBuf,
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
        "shell-runner-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    Tree(root)
}

fn sequence(names: &[&str]) -> impl FnMut() -> String + use<> {
    let mut names: Vec<String> = names.iter().rev().map(|name| (*name).to_owned()).collect();
    move || names.pop().unwrap()
}

fn mv(from: &str, to: &str) -> Command {
    let mut command = Command::new("mv");
    command.arg(from).arg(to);
    command
}

#[test]
fn unquoted_words_join_with_one_space() {
    assert_eq!(
        rendered_text(&mv("/a/tmp/x_2024-01-02_03:04:05.5+1", "/b/@c]-d")).as_deref(),
        Some("mv /a/tmp/x_2024-01-02_03:04:05.5+1 /b/@c]-d")
    );
}

/// shlex 1.3.0 quoting (quoter 0x5c67050): whole-word single quotes when
/// the word has no `'`, `^` or `\\`, otherwise chunks in double quotes.
#[test]
fn words_shlex_would_quote_are_quoted() {
    for (word, quoted) in [
        ("a b", "'a b'"),
        ("a$b", "'a$b'"),
        ("a,b", "'a,b'"),
        ("a=b", "'a=b'"),
        ("a(b", "'a(b'"),
        ("é", "'é'"),
        ("a\tb", "'a\tb'"),
        ("a'b", "\"a'b\""),
        ("a\\b", "\"a\\\\b\""),
        ("^a", "'^a'"),
        ("a^b", "a'^b'"),
        ("a'$b", "\"a'\"'$b'"),
    ] {
        assert_eq!(rendered_text(&mv(word, "/b")), Some(format!("mv {quoted} /b")), "{word:?}");
        assert_eq!(
            rendered_words(&format!("mv {quoted} /b")),
            Some(vec!["mv".to_owned(), word.to_owned(), "/b".to_owned()]),
            "{word:?}"
        );
    }
}

/// The inverse accepts only the renderer's own spelling. (std's `Command`
/// stores a NUL argument as `<string-with-nul>`, so the quoter's NUL error
/// cannot be reached through it.)
#[test]
fn foreign_spellings_are_refused() {
    assert_eq!(rendered_text(&mv("a\0b", "/b")).as_deref(), Some("mv '<string-with-nul>' /b"));
    for text in ["mv \"a b\" /b", "mv a\\ b /b", "mv '' /b", "mv 'a' /b", "mv  /a /b", "mv 'a"] {
        assert_eq!(rendered_words(text), None, "{text:?}");
    }
    assert_eq!(rendered_words("mv /a /b"), Some(vec!["mv".into(), "/a".into(), "/b".into()]));
}

#[test]
fn blank_words_are_dropped_before_the_join() {
    let mut command = mv("/a", "/b");
    command.arg(" ").arg("");
    assert_eq!(rendered_text(&command).as_deref(), Some("mv /a /b"));
}

#[test]
fn discard_wrapping_follows_the_three_branches() {
    assert_eq!(discard_wrapped("mv /a /b").unwrap(), "(mv /a /b) > /dev/null 2>&1");
    assert_eq!(discard_wrapped("x 2>&1 y").unwrap(), "x 2>&1 y");
    assert_eq!(discard_wrapped("(x").unwrap_err(), "invalid cmd: (x");
    assert_eq!(discard_wrapped("x)").unwrap_err(), "invalid cmd: x)");
    // The `2>&1` test comes first (0x15360e5 before 0x1536100).
    assert_eq!(discard_wrapped("(x 2>&1)").unwrap(), "(x 2>&1)");
}

#[test]
fn a_successful_shell_move_publishes_the_file() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let target = tree.0.join("out/file");
    let mut staging = Staging::new(base.to_str().unwrap()).with_names(sequence(&["one", "out"]));
    staging.write_bytes_to_file(b"7", &target, &mut run_discarding)?;
    assert_eq!(fs::read(&target)?, b"7");
    assert!(fs::symlink_metadata(base.join(format!("tmp/{STAGING_DIR}/one"))).is_err());
    Ok(())
}

/// A real `mv` refused by ENAMETOOLONG exits 1 under `/bin/sh`, so the
/// error is the wait-status text naming the wrapped command.
#[test]
fn a_failing_shell_move_names_the_wrapped_command() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base");
    let target = tree.0.join("y".repeat(300));
    let mut staging = Staging::new(base.to_str().unwrap()).with_names(sequence(&["kept", "out"]));
    let error = staging
        .write_bytes_to_file(b"9", &target, &mut run_discarding)
        .unwrap_err();
    let staged = format!("{}/tmp/{STAGING_DIR}/kept", base.display());
    assert_eq!(
        error.to_string(),
        format!(
            "Shell::wait_inner failed, cmd: (mv {staged} {}) > /dev/null 2>&1",
            target.display()
        )
    );
    assert_eq!(fs::read(&staged)?, b"9");
    Ok(())
}

/// A quoted `cham_dir` runs through `/bin/sh` as well, and a failure names
/// the quoted command. A `2>&1` in a word leaves the text unwrapped, so the
/// shell still runs the move.
#[test]
fn quoted_words_run_through_the_shell() -> io::Result<()> {
    let tree = tree();
    let base = tree.0.join("base dir");
    let target = tree.0.join("out file");
    let mut staging = Staging::new(base.to_str().unwrap()).with_names(sequence(&["a", "o", "b", "p", "c", "q"]));
    staging.write_bytes_to_file(b"1", &target, &mut run_discarding)?;
    assert_eq!(fs::read(&target)?, b"1");
    let long = tree.0.join("z ".repeat(150));
    let error = staging
        .write_bytes_to_file(b"2", &long, &mut run_discarding)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "Shell::wait_inner failed, cmd: (mv '{}/tmp/{STAGING_DIR}/b' '{}') > /dev/null 2>&1",
            base.display(),
            long.display()
        )
    );
    let odd = tree.0.join("x2>&1");
    staging.write_bytes_to_file(b"3", &odd, &mut run_discarding)?;
    assert_eq!(fs::read(&odd)?, b"3");
    Ok(())
}
