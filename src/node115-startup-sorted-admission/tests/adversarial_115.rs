//! Adversarial and #115 boundary tests for `node115-startup-sorted-admission`.
use node115_startup_admission::{Entry, Metadata, View};
use node115_startup_sorted_admission::admit_sorted_listing;

#[test]
fn sorts_by_raw_utf8_bytes_and_filters_disallowed_entries() {
    let entries = [
        Entry::Path { joined_path_bytes: b"/d/b", metadata: Metadata::Mode(0o100644) },
        Entry::Path { joined_path_bytes: b"/d/dir", metadata: Metadata::Mode(0o040755) },
        Entry::Path { joined_path_bytes: b"/d/\xff", metadata: Metadata::Mode(0o100644) },
        Entry::Path { joined_path_bytes: b"/d/A", metadata: Metadata::Mode(0o100644) },
        Entry::Path { joined_path_bytes: b"/d/a", metadata: Metadata::Failed },
        Entry::Path { joined_path_bytes: b"/d/a", metadata: Metadata::Mode(0o100644) },
    ];
    let non_dirs = admit_sorted_listing(View::NonDirectories, Ok::<_, ()>(&entries)).unwrap();
    assert_eq!(non_dirs, vec!["/d/A", "/d/a", "/d/a", "/d/b"]);

    let dirs = admit_sorted_listing(View::Directories, Ok::<_, ()>(&entries)).unwrap();
    assert_eq!(dirs, vec!["/d/dir"]);
}

#[test]
fn empty_and_error_propagation() {
    let empty: [Entry<'_>; 0] = [];
    assert!(admit_sorted_listing(View::NonDirectories, Ok::<_, ()>(&empty))
        .unwrap()
        .is_empty());
    assert_eq!(
        admit_sorted_listing(View::NonDirectories, Err::<&[Entry<'_>], _>(42u32)),
        Err(42u32)
    );
}
