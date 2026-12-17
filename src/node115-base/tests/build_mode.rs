//! Synthetic argv from the #115 LazyLock initializer and Unicode table.
use node115_base::build_mode::argument_summary;

fn summarize(input: &[&str]) -> String {
    argument_summary(input.iter().copied().map(str::to_owned))
}

#[test]
fn includes_program_and_skips_only_long_flags() {
    for (args, expected) in [
        (&[][..], ""),
        (&["--", "--flag", "--/cham/"], ""),
        (&["/opt/hl/cham/release"], "release"),
        (
            &["/opt/hl/cham/run-client", "--chain", "Mainnet"],
            "run Mainnet",
        ),
        (
            &["run-client", "-", "-x", " --test "],
            "run-client - -x --test",
        ),
        (&["/a/cham/x-Y-z", "A-B", "/cham/-x"], "x-Y A-B"),
        (&["/quite/long/path/to/cham/dir/β-2"], "β"),
        (&["a", "", "b", "  ", "c"], "a  b  c"),
        (&[" /CHAM/X-Y ", "a/cham/b-c-d"], "/CHAM/X-Y b-c"),
    ] {
        assert_eq!(summarize(args), expected);
    }
}

#[test]
fn trim_uses_the_target_white_space_set_and_preserves_case() {
    for ch in ('\t'..='\r').chain('\u{2000}'..='\u{200a}').chain([
        ' ', '\u{85}', '\u{a0}', '\u{1680}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ]) {
        assert_eq!(summarize(&["a", &format!("{ch}İΔ{ch}"), "b"]), "a İΔ b");
    }
    for ch in ['\u{1c}', '\u{200b}', '\u{feff}'] {
        let value = format!("{ch}X{ch}");
        assert_eq!(summarize(&[&value]), value);
    }
}

#[test]
#[should_panic(expected = "!arg.ends_with('/')")]
fn cham_directory_has_no_file_component() {
    summarize(&["/cham/"]);
}
