//! The #115 run-client watch list (0x1565360 / 0x1568840) and its link to the age decision.
use node115_base::fod_age::FileOrTree;
use node115_base::production::{
    ClientRestart, Watched, WatchedPath, client_age_restart, client_watched,
};

#[test]
fn client_watch_list_is_the_single_upload_file_at_1800_seconds() {
    let list = client_watched();
    assert_eq!(
        list,
        vec![Watched {
            path: WatchedPath::File("/tmp/zip_and_upload_ren".into()),
            max_age_secs: 1800.0
        }]
    );
    assert_eq!(
        list.capacity(),
        1,
        "the in-place collect keeps the one-entry allocation"
    );
    assert_eq!(std::mem::size_of::<Watched>(), 40);
    match list[0].path.as_target() {
        FileOrTree::Path(p) => assert_eq!(p.to_str(), Some("/tmp/zip_and_upload_ren")),
        FileOrTree::Tree(_) => panic!("tag 0 is the direct age call"),
    }
    assert!(matches!(
        WatchedPath::Tree("/x".into()).as_target(),
        FileOrTree::Tree(_)
    ));
}

#[test]
fn the_decision_samples_the_listed_path_against_its_base_threshold() {
    let entry = &client_watched()[0];
    let WatchedPath::File(want) = &entry.path else {
        panic!("file entry")
    };
    let base = entry.max_age_secs;
    // Counter 0: the threshold is the base value; strictly above it is stale.
    let seen = std::cell::RefCell::new(None);
    let r = client_age_restart(base, 0, |p| {
        *seen.borrow_mut() = Some(p.to_string());
        Ok::<f64, ()>(base + 1.0)
    });
    assert_eq!(r, Some(ClientRestart::Stale));
    assert_eq!(seen.borrow().as_deref(), Some(want.as_str()));
    // Boundary: an age equal to the threshold keeps the client running.
    assert_eq!(client_age_restart(base, 0, |_| Ok::<f64, ()>(base)), None);
    // Grace: elapsed below the threshold never samples.
    assert_eq!(
        client_age_restart(base - 1.0, 0, |_| -> Result<f64, ()> {
            panic!("sampled early")
        }),
        None
    );
}
