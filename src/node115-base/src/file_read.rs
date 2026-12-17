//! File reads in node #115 base/src/u.rs. The plain text helper trims
//! whitespace. The document reader passes the entire buffer to its decoder.

use crate::limited_display::LimitedDisplay;
use std::{fs, path::Path};

/// Read the UTF-8 file and return an owned copy without surrounding
/// Unicode whitespace (0x1502320).
///
/// # Errors
/// The file cannot be read or contains invalid UTF-8.
#[track_caller]
pub fn read_file_to_string(path: &str) -> anyhow::Result<String> {
    let text = fs::read_to_string(path)
        .map_err(|error| anyhow::anyhow!("read_file_to_string {path}: {error}"))?;
    Ok(text.trim().to_owned())
}

/// Read arbitrary bytes, as used by the file digest at 0x15b8b50.
///
/// # Errors
/// Reading failed. The diagnostic includes the supplied path.
pub fn read_file_to_bytes(path: &str) -> anyhow::Result<Vec<u8>> {
    fs::read(path).map_err(|error| anyhow::anyhow!("read_file_to_bytes {path}: {error}"))
}

/// Input selected by the extension check at 0x1501cbc, before parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum Document {
    Text(String),
    MessagePack(Vec<u8>),
}

/// Read an already expanded path. Only the final extension participates
/// in the ASCII case-insensitive comparison. The payload is unmodified.
///
/// # Errors
/// The path is missing, is not a regular file, cannot be read, or the
/// text branch encounters invalid UTF-8.
#[inline]
pub fn read_document(path: String) -> anyhow::Result<Document> {
    if !crate::daily_liner::is_file(&path) {
        let message = format!("{}", LimitedDisplay(format_args!("missing file: {path}")));
        return Err(anyhow::Error::msg(message));
    }
    if Path::new(&path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
    {
        let bytes = fs::read(&path).map_err(|error| anyhow::anyhow!("read: {path}: {error}"))?;
        Ok(Document::MessagePack(bytes))
    } else {
        let text = fs::read_to_string(&path)
            .map_err(|error| anyhow::anyhow!("read_to_string: {path}: {error}"))?;
        Ok(Document::Text(text))
    }
}

/// Parse the first whitespace-delimited field in the output of wc -l
/// (0x1500f33). The remaining fields may contain spaces in the file name.
///
/// # Errors
/// There is no field or the first field is not an unsigned count.
pub fn line_count(path: &str, output: &str) -> anyhow::Result<u64> {
    let field = output
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("file_n_lines empty wc output {path}"))?;
    Ok(field.parse()?)
}

/// Supply the command fields at 0x1500e50 to a runner returning decoded
/// output. The exact .lz4 suffix forces the argument cache but does not
/// change the command.
///
/// # Errors
/// Command preparation, output retrieval or count parsing failed.
#[track_caller]
pub fn file_n_lines(
    path: &str,
    run: impl FnOnce([&str; 3]) -> anyhow::Result<String>,
) -> anyhow::Result<u64> {
    if path.ends_with(".lz4") {
        let _ = crate::build_mode::cached_arguments();
    }
    line_count(path, &run(["wc", "-l", path])?)
}

/// Periodic probe at 0x1563bc0. Both the count and tolerance text are
/// discarded. A successful count of zero still triggers the read.
pub fn probe_tolerance(path: &str, run: impl FnOnce([&str; 3]) -> anyhow::Result<String>) {
    let _ = crate::build_mode::cached_arguments();
    if file_n_lines(path, run).is_ok()
        && let Ok(text) = read_file_to_string(&format!("{path}.tolerance"))
    {
        let _ = text.trim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_count_checks_only_the_first_field() {
        for (text, expected) in [
            ("0", 0),
            (" \t+00021\u{1680}file 2", 21),
            ("\u{3000}18446744073709551615\r\n", u64::MAX),
        ] {
            assert_eq!(line_count("a", text).unwrap(), expected);
        }
        for text in ["+", "-", "-1", "1a 7", "０", "18446744073709551616"] {
            assert!(
                line_count("a", text)
                    .unwrap_err()
                    .is::<std::num::ParseIntError>()
            );
        }
        assert_eq!(
            line_count("a b", " \t\u{2002}").unwrap_err().to_string(),
            "file_n_lines empty wc output a b"
        );
    }

    #[test]
    fn line_count_passes_the_whole_path_and_propagates_failure() {
        for path in ["a b", "δ.lz4", ".lz4", "a.LZ4", "a.lz4.old"] {
            let count = file_n_lines(path, |args| {
                assert_eq!(args, ["wc", "-l", path]);
                Ok("17".to_owned())
            });
            assert_eq!(count.unwrap(), 17);
        }
        let failure = file_n_lines("x", |_| anyhow::bail!("no output"));
        assert_eq!(failure.unwrap_err().to_string(), "no output");
    }

    #[test]
    fn plain_reads_and_document_dispatch() {
        let dir = std::env::temp_dir().join(format!("node115-file-read-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let root = dir.to_str().unwrap();
        let file = format!("{root}/a");
        for (message, operation) in [
            (read_file_to_bytes(&file).unwrap_err(), "read_file_to_bytes"),
            (
                read_file_to_string(&file).unwrap_err(),
                "read_file_to_string",
            ),
        ] {
            let error = fs::read(&file).unwrap_err();
            assert_eq!(message.to_string(), format!("{operation} {file}: {error}"));
        }
        for missing in [&file[..], root] {
            assert_eq!(
                read_document(missing.into()).unwrap_err().to_string(),
                format!("missing file: {missing}")
            );
        }
        let long = "δ".repeat(6000);
        assert_eq!(
            read_document(long).unwrap_err().to_string(),
            format!("missing file: {}[...]", "δ".repeat(4993))
        );
        let contents = "\u{2003} a\nb \u{3000}";
        for name in ["a", ".rmp", "a.rmp.json", "file.rmp.", "a.ｒｍｐ"] {
            let path = format!("{root}/{name}");
            fs::write(&path, contents).unwrap();
            assert_eq!(read_file_to_string(&path).unwrap(), "a\nb");
            assert_eq!(read_file_to_bytes(&path).unwrap(), contents.as_bytes());
            assert_eq!(
                read_document(path).unwrap(),
                Document::Text(contents.into())
            );
        }
        for extension in ["rmp", "Rmp", "rMp", "rmP", "RMp", "RmP", "rMP", "RMP"] {
            let path = format!("{file}.{extension}");
            fs::write(&path, [0xff, 0]).unwrap();
            assert_eq!(
                read_document(path).unwrap(),
                Document::MessagePack(vec![0xff, 0])
            );
        }
        fs::write(&file, [0xff]).unwrap();
        let error = fs::read_to_string(&file).unwrap_err();
        assert_eq!(
            read_document(file.clone()).unwrap_err().to_string(),
            format!("read_to_string: {file}: {error}")
        );
        assert_eq!(
            read_file_to_string(&file).unwrap_err().to_string(),
            format!("read_file_to_string {file}: {error}")
        );
        fs::write(format!("{file}.tolerance"), " 9 \n").unwrap();
        probe_tolerance(&file, |_| Ok("0".to_owned()));
        probe_tolerance(&file, |_| Ok("invalid".to_owned()));
        fs::remove_dir_all(dir).unwrap();
    }
}
