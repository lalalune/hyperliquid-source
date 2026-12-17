use node115_base::daily_liner::DailyLiner;
use std::{fs, panic::catch_unwind};

#[test]
fn failed_final_flush_releases_the_directory_registration() {
    // The unwind path at 0x57e2094 still reaches 0x57e2b20.
    let root = std::env::temp_dir().join(format!("daily-final-flush-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let day = chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let open = || DailyLiner::open(root.to_str().unwrap(), "line", || day, || unreachable!());
    let first = open();
    let path = root.join("data/line/20240229");
    fs::create_dir(&path).unwrap();
    assert!(catch_unwind(|| drop(first)).is_err());
    fs::remove_dir(&path).unwrap();

    // A stale registration would invoke the unreachable suffix generator.
    let mut replacement = open();
    replacement.write_record(&day, b"reopened");
    drop(replacement);
    assert_eq!(fs::read(path).unwrap(), b"reopened");
    fs::remove_dir_all(root).unwrap();
}
