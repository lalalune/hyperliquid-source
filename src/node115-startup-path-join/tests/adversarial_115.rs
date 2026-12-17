//! Adversarial and #115 boundary tests for `node115-startup-path-join`.
use node115_startup_admission::{Metadata, View};
use node115_startup_path_join::{admit_named_listing, join_path_bytes, NameEntry};
use std::ffi::CString;

#[test]
fn join_path_bytes_edge_cases() {
    assert_eq!(join_path_bytes(b"/var/hl", b"sub"), b"/var/hl/sub");
    assert_eq!(join_path_bytes(b"/var/hl/", b"sub"), b"/var/hl/sub");
    assert_eq!(join_path_bytes(b"", b"sub"), b"sub");
    assert_eq!(join_path_bytes(b"/var/hl", b"/abs/override"), b"/abs/override");
    assert_eq!(join_path_bytes(b"/var/hl", b""), b"/var/hl/");
    // Preserves non-UTF-8 raw bytes without lossy replacement
    assert_eq!(join_path_bytes(b"/dir", b"\xff\xfe"), b"/dir/\xff\xfe");
}

#[test]
fn failed_entries_and_outer_err_never_invoke_metadata_callback() {
    let mut calls = 0usize;
    let err = admit_named_listing(
        View::NonDirectories,
        b"/base",
        Err::<&[NameEntry<'_>], _>("io-err"),
        &mut |_| {
            calls += 1;
            Metadata::Mode(0o100644)
        },
    );
    assert_eq!(err, Err("io-err"));
    assert_eq!(calls, 0);

    let ok_name = CString::new("a.bin").unwrap();
    let failed_meta = CString::new("b.broken").unwrap();
    let non_utf8 = CString::new(vec![0xffu8, b'x']).unwrap();
    let entries = [
        NameEntry::Failed,
        NameEntry::Name(&ok_name),
        NameEntry::Failed,
        NameEntry::Name(&failed_meta),
        NameEntry::Name(&non_utf8),
    ];
    let mut seen = Vec::new();
    let admitted =
        admit_named_listing(View::NonDirectories, b"/base/", Ok::<_, ()>(&entries), &mut |p| {
            seen.push(p.to_vec());
            if p.ends_with(b"b.broken") {
                Metadata::Failed
            } else {
                Metadata::Mode(0o100644)
            }
        })
        .unwrap();
    assert_eq!(
        seen,
        vec![
            b"/base/a.bin".to_vec(),
            b"/base/b.broken".to_vec(),
            b"/base/\xffx".to_vec(),
        ]
    );
    assert_eq!(
        admitted,
        vec!["/base/a.bin".to_string(), "/base/b.broken".to_string()]
    );
}
