#![forbid(unsafe_code)]
use anyhow::Result;
use restore_words::{Prepared, is_dir};
use std::{fs, hint::black_box, path::Path};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline]
fn ensure_dirs(dir: &str) -> Result<()> {
    if !is_dir(dir) {
        fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("ensure_dirs {dir}: {e}"))?;
    }
    Ok(())
}

#[inline(never)]
#[track_caller]
fn copy(src: &str, dst: &str, link: bool) -> Result<()> {
    if !is_dir(src) {
        return Err(anyhow::anyhow!(
            "{}",
            &format_args!("copy_dir_with_options {src}")
        ));
    }
    let dir = Path::new(dst)
        .parent()
        .and_then(Path::to_str)
        .unwrap_or(dst);
    ensure_dirs(dir)?;
    let args = ["cp", if link { "-al" } else { "-R" }, src, dst];
    let plan = Prepared::from_words(&args)?;
    // Offline boundary. Use a fixed diagnostic path and discard the text.
    black_box(plan.statement("/tmp/fixture")?);
    Ok(())
}
fn main() {
    black_box(copy as fn(&str, &str, bool) -> Result<()>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_restore_copy::{prepare_checkpoint_copy, prepare_first_copy};
    use restore_words::output_path;
    use std::{borrow::Cow, process::Command};

    #[test]
    fn filter_and_quote() -> Result<()> {
        let prepared =
            Prepared::from_words(&["cp", "-al", "", " \t", "\u{2003}", "  root/α  ", "O'Brien"])?;
        assert_eq!(prepared.command, "cp -al '  root/α  ' \"O'Brien\"");
        assert_eq!(prepared.capture, None);
        assert_eq!(Prepared::from_words(&[" ", ""])?.command, "");
        for input in [&["a\0", "b"][..], &["a b", "\0"], &["\0"]] {
            let e = Prepared::from_words(input).unwrap_err();
            let nul = e.downcast_ref::<shlex::QuoteError>().unwrap();
            assert_eq!(format!("{nul:?}"), "Nul");
            assert_eq!(
                e.to_string(),
                "cannot shell-quote string containing nul byte"
            );
        }
        Ok(())
    }

    #[test]
    fn redirect_order() -> Result<()> {
        let mut p = Prepared::from_words(&["cp", "-R", "s p", "d"])?;
        assert_eq!(p.statement("/x")?, "(cp -R 's p' d) > /x 2>&1 && rm /x");
        p.capture = Some(true);
        assert_eq!(p.statement("/x")?, "(cp -R 's p' d) > /x 2>&1 && rm /x");
        p.capture = Some(false);
        assert_eq!(p.statement("/x")?, "(cp -R 's p' d) > /dev/null 2>&1");
        for cmd in ["(cmd", "cmd)"] {
            p.command = cmd.into();
            assert_eq!(
                p.statement("/x").unwrap_err().to_string(),
                format!("invalid cmd: {cmd}")
            );
        }
        for cmd in [
            "(2>&1)",
            "2>&1",
            "cp -al 'a2>&1z' dst",
            "0123456789abcdef 0123456789abcdef 2>&1",
        ] {
            p.command = cmd.into();
            assert!(matches!(p.statement("/x")?,Cow::Borrowed(s) if s==cmd));
        }
        Ok(())
    }

    #[test]
    fn output_preparation() {
        let a = "/home/db//tmp/shell_rs_out/id";
        let b = "/tmp//home/db//tmp/shell_rs_out/id";
        for (failures, expect, chosen) in [
            (0, vec![a, a], Some(a)),
            (1, vec![a, b, b], Some(b)),
            (2, vec![a, b, a], Some(a)),
            (3, vec![a, b, a], None),
        ] {
            let mut seen = vec![];
            let p = output_path("/home/db/", "id", |path| {
                seen.push(path.to_string());
                anyhow::ensure!(seen.len() > failures, "attempt {}", seen.len());
                Ok(())
            });
            assert_eq!(seen, expect);
            if let Some(s) = chosen {
                assert_eq!(p.unwrap(), s)
            } else {
                assert_eq!(p.unwrap_err().to_string(), "attempt 3")
            }
        }
    }

    fn inspect(command: Command) -> Result<Prepared> {
        let words = std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|s| s.to_str().unwrap())
            .collect::<Vec<_>>();
        Prepared::from_words(&words)
    }

    #[test]
    fn restore_copy_fixture() -> Result<()> {
        let base = std::env::temp_dir().join(format!("words115-{}", std::process::id()));
        fs::create_dir(&base)?;
        struct Remove(std::path::PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap()
            }
        }
        let _cleanup = Remove(base.clone());
        let row = base.join("height 1/");
        let src = row.join("EvmState");
        let dst = base.join("live d");
        let checkpoint = base.join("target/1");
        let source = src.to_str().unwrap();
        let target = checkpoint.to_str().unwrap();
        assert_eq!(
            copy(source, target, true).unwrap_err().to_string(),
            format!("copy_dir_with_options {source}")
        );
        assert!(!checkpoint.parent().unwrap().exists());
        fs::create_dir(&row)?;
        fs::write(&src, b"")?;
        assert!(copy(source, target, true).is_err());
        fs::remove_file(&src)?;
        fs::create_dir(&src)?;
        copy(source, target, false)?;
        assert!(checkpoint.parent().unwrap().is_dir());
        assert!(!checkpoint.exists());
        let first = inspect(prepare_first_copy(&row, &dst)?)?;
        let second = inspect(prepare_checkpoint_copy(&row, &checkpoint)?)?;
        assert_eq!(
            first.command,
            format!("cp -al '{}/EvmState' '{}'", row.display(), dst.display())
        );
        assert_eq!(
            second.command,
            format!("cp -al '{}/EvmState' {target}/EvmState", row.display())
        );
        assert!(dst.is_dir() && checkpoint.is_dir() && !checkpoint.join("EvmState").exists());
        let file = base.join("file");
        fs::write(&file, b"")?;
        let bad = file.join("dest");
        assert!(
            copy(source, bad.to_str().unwrap(), true)
                .unwrap_err()
                .to_string()
                .starts_with(&format!("ensure_dirs {}: ", file.display()))
        );
        Ok(())
    }
}
