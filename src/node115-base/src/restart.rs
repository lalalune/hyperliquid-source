//! Restart paging setting read at #115 0x1562300. The two roots correspond
//! to the String fields at offsets 24 and 0 of the shared static config.

/// Replace exactly one leading `~/`. The home resolver is lazy, including
/// for an empty path, a bare tilde and a named user's path.
#[inline]
pub fn expand_home<'a>(path: &str, home: impl FnOnce() -> &'a String) -> String {
    if let Some(tail) = path.strip_prefix("~/") {
        format!("{}/{tail}", *home())
    } else {
        path.to_owned()
    }
}

/// Read the setting on each call. Zero, an unreadable setting and invalid
/// JSON all give the same minimum threshold of one at 0x1562372.
#[inline]
pub fn restart_threshold<'a>(cham_dir: &String, home: impl FnOnce() -> &'a String) -> u64 {
    load_count(
        &format!("{}/hyperliquid_data/n_restarts_to_page.json", *cham_dir),
        home,
    )
    .max(1)
}

// This consumer always supplies a .json suffix. The alternate MessagePack
// arm of the general file reader at 0x1501b80 is unreachable here.
#[inline(never)]
#[track_caller]
fn load_count<'a>(path: &str, home: impl FnOnce() -> &'a String) -> u64 {
    let expanded = expand_home(path, home);
    // 0x1501bb0 shares the existence probe and second metadata lookup.
    if !crate::daily_liner::is_file(&expanded) {
        return 0;
    }
    std::fs::read_to_string(&expanded)
        .ok()
        .and_then(|text| json_count(&text))
        .unwrap_or(0)
}

// The number visitor at 0x1574a60 requires an unsigned integer and a
// complete document. The 0x100002600 mask admits just these four bytes.
#[inline]
fn json_count(text: &str) -> Option<u64> {
    let digits = text.trim_matches([' ', '\t', '\r', '\n']);
    if digits.starts_with('0') && digits.len() > 1 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expand_an_initial_tilde_slash_once() {
        let home = String::from("/home/é/");
        for path in ["", "~", "~name/test", "a/~/b", " ~/", "～/test", "/~"] {
            assert_eq!(expand_home(path, || panic!("unexpected resolution")), path);
        }
        assert_eq!(expand_home("~/", || &home), "/home/é//");
        assert_eq!(expand_home("~//~/../δ", || &home), "/home/é///~/../δ");
    }

    #[test]
    fn require_one_whole_unsigned_json_integer() {
        assert_eq!(json_count(" \r0\n\t"), Some(0));
        assert_eq!(json_count("18446744073709551615"), Some(u64::MAX));
        for invalid in [
            "",
            " ",
            "\u{000B}7",
            "3\u{a0}",
            "2 3",
            "01",
            "+1",
            "-1",
            "-0",
            "2e1",
            "4.0",
            "18446744073709551616",
            "\"6\"",
            "[4]",
            "８",
        ] {
            assert_eq!(json_count(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn reload_setting_and_apply_the_minimum_after_errors() {
        let root = std::env::temp_dir().join(format!("node115-restart-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let home = root.to_str().unwrap().to_owned();
        let folder = root.join("hl/hyperliquid_data");
        std::fs::create_dir_all(&folder).unwrap();
        let setting = folder.join("n_restarts_to_page.json");
        let cham = String::from("~/hl");
        let read = || restart_threshold(&cham, || &home);
        assert_eq!(read(), 1);
        std::fs::create_dir(&setting).unwrap();
        assert_eq!(read(), 1);
        std::fs::remove_dir(&setting).unwrap();
        for (data, expected) in [
            (&b"0"[..], 1),
            (b" \t6\r\n", 6),
            (b"\xff", 1),
            (b"4 2", 1),
            (b"18446744073709551615", u64::MAX),
            (b"18446744073709551616", 1),
        ] {
            std::fs::write(&setting, data).unwrap();
            assert_eq!(read(), expected);
            assert_eq!(
                restart_threshold(&format!("{home}/hl"), || panic!("absolute")),
                expected
            );
        }
        #[cfg(unix)]
        {
            let target = folder.join("count");
            std::fs::remove_file(&setting).unwrap();
            std::os::unix::fs::symlink(&target, &setting).unwrap();
            assert_eq!(read(), 1);
            std::fs::write(&target, "23").unwrap();
            assert_eq!(read(), 23);
            std::fs::remove_file(&target).unwrap();
            assert_eq!(read(), 1);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
