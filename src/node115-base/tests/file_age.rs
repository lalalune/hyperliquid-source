use node115_base::file_age::{FileOrDirectory, fod_age};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[test]
fn listing_reduces_successful_ages_and_falls_back_only_if_needed() {
    let now = SystemTime::now();
    let nonce = now.duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("age-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let stamped = |name, stamp| {
        let path = root.join(name);
        File::create(&path).unwrap().set_modified(stamp).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let old = stamped("b", now - Duration::from_secs(86_400));
    let new = stamped("c", now - Duration::from_secs(600));
    let future = stamped("d", now + Duration::from_secs(86_400));
    let absent = root.join("a").to_str().unwrap().to_owned();
    let root_path = root.to_str().unwrap().to_owned();
    let dir = FileOrDirectory::Directory(root_path.clone());
    let before = fod_age(&new).unwrap();
    let youngest = dir
        .age_with_listing(|path| {
            assert_eq!(path, root_path);
            BTreeSet::from([absent.clone(), old.clone(), new.clone(), future.clone()])
        })
        .unwrap();
    assert!((before..=fod_age(&new).unwrap()).contains(&youngest));
    assert!(
        FileOrDirectory::File(old)
            .age_with_listing(|_| unreachable!())
            .unwrap()
            > youngest
    );
    for entries in [
        BTreeSet::new(),
        BTreeSet::from([future.clone(), absent.clone()]),
    ] {
        let before = fod_age(&root_path).unwrap();
        let actual = dir.age_with_listing(|_| entries).unwrap();
        assert!((before..=fod_age(&root_path).unwrap()).contains(&actual));
    }
    assert_eq!(
        fod_age(&future).unwrap_err().to_string(),
        format!(
            "fod_age could not convert file mtime to SystemDuration {future}: second time provided was later than self"
        )
    );
    let expected = format!(
        "fod_age metadata {absent}: {}",
        fs::metadata(&absent).unwrap_err()
    );
    assert_eq!(
        FileOrDirectory::Directory(absent)
            .age_with_listing(|_| BTreeSet::new())
            .unwrap_err()
            .to_string(),
        expected
    );
    fs::remove_dir_all(root).unwrap();
}
