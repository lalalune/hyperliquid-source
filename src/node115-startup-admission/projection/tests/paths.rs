use node115_startup_admission::{admit_listing, Entry, Metadata, View};

fn path(bytes: &[u8], metadata: Metadata) -> Entry<'_> {
    Entry::Path {
        joined_path_bytes: bytes,
        metadata,
    }
}

fn admitted(view: View, entries: &[Entry<'_>]) -> Vec<String> {
    admit_listing::<()>(view, Ok(entries)).unwrap()
}

#[test]
fn collected_pairs_are_unique_before_view_projection() {
    use node115_startup_projection::admit_collected_listing;
    let dir = Metadata::Mode(0x4000);
    let entries = [
        path(b"2", dir),
        path(b"10", Metadata::Failed),
        path(b"2", Metadata::Mode(0x8000)),
        path(b"2", dir),
        path(b"10", dir),
        path(b"2", Metadata::Failed),
        Entry::Failed,
        path(b"\xff", dir),
    ];
    for view in [View::Directories, View::NonDirectories] {
        assert_eq!(admit_collected_listing(view, Err(17)), Err(17));
        assert_eq!(
            admit_collected_listing::<()>(view, Ok(&entries)).unwrap(),
            ["10", "2"]
        );
    }
    assert_eq!(admitted(View::Directories, &entries), ["2", "2", "10"]);
}

#[test]
fn projection_moves_string_buffers_and_grows_only_on_kept_rows() {
    use node115_startup_projection::project_paths;
    use std::collections::BTreeSet;
    for view in [View::Directories, View::NonDirectories] {
        let flag = view == View::Directories;
        for (count, capacity) in [(0, 0), (1, 4), (4, 4), (5, 8), (8, 8), (9, 16), (17, 32)] {
            let mut pairs = BTreeSet::new();
            let mut buffers = Vec::new();
            for index in 0..40 {
                let mut name = String::with_capacity(64);
                name.push_str(&format!("{index:02}"));
                let keep = index % 2 == 1 && buffers.len() < count;
                if keep {
                    buffers.push((name.as_ptr(), name.capacity()));
                }
                pairs.insert((name, if keep { flag } else { !flag }));
            }
            let paths = project_paths(view, pairs);
            assert_eq!(paths.capacity(), capacity);
            assert_eq!(paths.len(), count);
            for (index, name) in paths.iter().enumerate() {
                assert_eq!(name, &format!("{:02}", 2 * index + 1));
                assert_eq!((name.as_ptr(), name.capacity()), buffers[index]);
            }
        }
    }
}
