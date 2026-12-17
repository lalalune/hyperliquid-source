use clap::{App, AppSettings, Arg, ArgMatches, Result};
use std::{ffi::OsString, os::unix::ffi::OsStringExt};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn instantiate(app: &mut App<'static, 'static>) -> Result<ArgMatches<'static>> {
    app.get_matches_from_safe_borrow(std::env::args_os())
}

fn main() {
    std::hint::black_box(instantiate as fn(_) -> _);
    assert_eq!(AppSettings::Propagated as u8, 39);
    assert_eq!(AppSettings::NoBinaryName as u8, 22);
    for first in [
        None,
        Some(&b""[..]),
        Some(b"/"),
        Some(b".."),
        Some(b"./"),
        Some(b"/a/b/."),
        Some(b"//a//b///"),
        Some(b"rel"),
        Some(b"/a/.."),
        Some(b"/\xff/end"),
        Some(b"/end/\xff"),
        Some(b"/\xc3\xa9"),
    ] {
        for skip in [false, true] {
            for configured in [None, Some("fixed")] {
                let mut app = App::new("probe").arg(Arg::with_name("rest").multiple(true));
                if skip {
                    app = app.setting(AppSettings::NoBinaryName);
                }
                if let Some(value) = configured {
                    app = app.bin_name(value);
                }
                let mut args = Vec::new();
                if let Some(bytes) = first {
                    args.push(OsString::from_vec(bytes.to_vec()));
                    args.push("tail".into());
                }
                let (name, rest) = project(&args, skip, configured);
                let matches = app.get_matches_from_safe_borrow(args.clone()).unwrap();
                let parsed: Vec<_> = matches.values_of_os("rest").into_iter().flatten().collect();
                assert_eq!(parsed, rest);
                assert_eq!(app.get_bin_name(), name);
                println!(
                    "{args:?} skip={skip} preset={configured:?} name={name:?} rest={parsed:?}"
                );
            }
        }
    }
}

// Independent Unix projection of the observed cursor and conditional write.
fn project<'a>(
    args: &'a [OsString],
    skip: bool,
    preset: Option<&'a str>,
) -> (Option<&'a str>, &'a [OsString]) {
    if skip || args.is_empty() {
        return (preset, args);
    }
    let leaf = args[0]
        .as_encoded_bytes()
        .rsplit(|&b| b == b'/')
        .find(|s| !s.is_empty() && *s != b".")
        .filter(|s| *s != b"..")
        .and_then(|s| std::str::from_utf8(s).ok());
    (preset.or(leaf), &args[1..])
}
