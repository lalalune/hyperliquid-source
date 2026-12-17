use node115_base::daily_liner::DailyLiner;
use node115_base::registration::{Registration, generated_name, name_suffix};
use node115_base::time::NaiveDateTime;
use std::{fs, panic::catch_unwind};

fn at(text: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f").unwrap()
}

#[test]
fn generated_suffix_hashes_the_quoted_name() {
    let text = generated_name(42, at("2024-02-29 23:00:00"));
    assert_eq!(text, "2024-02-29_23:00:00_42");
    assert_eq!(name_suffix(text), 14_420_642_658_797_047_240);
    assert_eq!(name_suffix(String::new()), 3_553_398_539_935_423_623);
    let text = generated_name(u32::MAX, at("2024-02-29 23:00:00.100"));
    assert_eq!(text, "2024-02-29_23:00:00.100_4294967295");
    assert_eq!(name_suffix(text), 4_632_843_794_014_808_572);
}

#[test]
fn registrations_release_only_the_key_they_own() {
    let first = Registration::with_fallback("files", "x", || unreachable!());
    assert!(!first.renamed());
    let other = Registration::strict("other", "x");
    assert!(catch_unwind(|| Registration::strict("files", "x")).is_err());
    let second = Registration::with_fallback("files", "x", || 7);
    assert_eq!(second.name(), "x_7");
    assert!(second.renamed());
    let error = catch_unwind(|| Registration::with_fallback("files", "x", || 7)).unwrap_err();
    assert_eq!(
        error.downcast_ref::<String>().unwrap(),
        "SingletonSet could not register files::x_7"
    );
    drop(first);
    let third = Registration::strict("files", "x");
    assert!(catch_unwind(|| Registration::strict("files", "x_7")).is_err());
    drop(second);
    let fourth = Registration::strict("files", "x_7");
    drop((other, third, fourth));
}

#[test]
fn rotates_in_both_directions_and_removes_only_empty_daily_files() {
    let root = std::env::temp_dir().join(format!("daily-liner-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let home = root.to_str().unwrap();
    let h23 = at("2024-02-29 23:00:00");
    let h0 = at("2024-03-01 00:00:00");
    let late = at("2024-02-29 01:00:00");
    for name in ["/abci", "abci/"] {
        assert!(catch_unwind(|| DailyLiner::open(home, name, || h23, || unreachable!())).is_err());
    }
    let mut times = [h23, h0].into_iter();
    let daily = DailyLiner::open(home, "abci", || times.next().unwrap(), || unreachable!());
    let dir = root.join("data/abci");
    assert!(daily.rotation(&late).is_none());
    let (date, hour, path) = daily.rotation(&h0).unwrap();
    assert_eq!((date, hour), (h0.date(), None));
    assert_eq!(std::path::Path::new(&path), dir.join("20240301"));
    let fallback = DailyLiner::open(home, "abci", || h23, || 42);
    assert_eq!(
        fallback.directory(),
        format!("{home}/data/abci_14420642658797047240")
    );
    drop(fallback);
    fs::write(dir.join("20240229"), b"").unwrap();
    let mut hourly = daily.into_hourly(&h23);
    assert!(!dir.join("20240229").exists());
    assert!(hourly.rotation(&h23).is_none());
    assert_eq!(
        hourly.rotation(&at("2024-03-01 23:00:00")).unwrap().1,
        Some(23)
    );
    for (time, record) in [(h23, b'a'), (h0, b'b'), (late, b'c'), (h23, b'd')] {
        hourly.write_record(&time, &[record]);
    }
    drop(hourly);
    assert_eq!(fs::read(dir.join("hourly/20240229/23")).unwrap(), b"ad");
    assert_eq!(fs::read(dir.join("hourly/20240301/0")).unwrap(), b"b");
    assert_eq!(fs::read(dir.join("hourly/20240229/1")).unwrap(), b"c");
    let mut daily = DailyLiner::open(home, "abci", || h23, || unreachable!());
    daily.write_record(&h23, b"keep");
    drop(daily.into_hourly(&h23));
    assert_eq!(fs::read(dir.join("20240229")).unwrap(), b"keep");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn attempts_publish_time_and_the_two_flags_control_extra_flush() {
    use node115_base::daily_liner::enable_extra_flush;

    let root = std::env::temp_dir().join(format!("daily-flush-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let home = root.to_str().unwrap();
    let now = at("2024-02-29 11:00:00");
    let late = at("2024-02-29 10:59:58");
    let make = |name| DailyLiner::open(home, name, || now, || unreachable!());
    let mut stream = make("requested");
    let mut ordinary = make("ordinary");
    let path = root.join("data/requested/20240229");
    let other = root.join("data/ordinary/20240229");
    assert_eq!(stream.last_time(), now);
    stream.request_extra_flush();
    for writer in [&mut stream, &mut ordinary] {
        writer.write_line(&now, |out| {
            assert_eq!(out.capacity(), 128);
            out.extend_from_slice(b"one");
            Ok::<_, ()>(())
        });
        writer.write_record(&now, b"two");
    }
    assert_eq!(fs::read(&path).unwrap(), b"one\n");
    enable_extra_flush();
    for writer in [&mut stream, &mut ordinary] {
        writer.write_line(&late, |out| {
            out.extend_from_slice(b"discard");
            Err(())
        });
        assert_eq!(writer.last_time(), late);
    }
    assert_eq!(fs::read(&path).unwrap(), b"one\ntwo");
    assert_eq!(fs::read(&other).unwrap(), b"one\n");
    stream.write_line(&late, |out| {
        out.resize(128, b'x');
        Ok::<_, ()>(())
    });
    let observed = fs::read(&path).unwrap();
    assert_eq!(&observed[7..135], &[b'x'; 128]);
    assert_eq!(observed[135], b'\n');
    drop((stream, ordinary));
    assert_eq!(fs::read(&other).unwrap(), b"one\ntwo");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_unused_stream_opens_when_replaced_or_dropped() {
    let root = std::env::temp_dir().join(format!("daily-release-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let day = at("2024-02-29 00:00:00");
    let next = at("2024-03-01 00:00:00");
    let mut stream = DailyLiner::open(root.to_str().unwrap(), "unused", || day, || unreachable!());
    let dir = root.join("data/unused");
    assert!(!dir.join("20240229").exists());
    stream.write_line(&next, |_| Err(()));
    assert_eq!(fs::read(dir.join("20240229")).unwrap(), b"");
    assert!(!dir.join("20240301").exists());
    assert_eq!(stream.last_time(), next);
    drop(stream);
    assert_eq!(fs::read(dir.join("20240301")).unwrap(), b"");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn hourly_rotation_unwinds_differently_during_preparation_and_release() {
    use std::panic::AssertUnwindSafe;

    let root = std::env::temp_dir().join(format!("hourly-unwind-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let start = at("2024-03-01 00:15:00");
    let late = at("2024-02-29 23:45:00");
    for (name, preparing) in [("prepare", true), ("release", false)] {
        let mut liner = DailyLiner::open(root.to_str().unwrap(), name, || start, || unreachable!())
            .into_hourly(&start);
        let hourly = root.join("data").join(name).join("hourly");
        let old = hourly.join("20240301/0");
        let parent = hourly.join("20240229");
        let new = parent.join("23");

        // Only the old writer's release at 0x476f7fe has the copy-on-unwind
        // handler at 0x476f8e1. Fail either side of that boundary.
        if preparing {
            fs::write(&parent, b"blocked").unwrap();
        } else {
            fs::create_dir(&old).unwrap();
        }
        let failure = catch_unwind(AssertUnwindSafe(|| liner.write_record(&late, b"lost")));
        let (selected, other) = if preparing {
            fs::remove_file(&parent).unwrap();
            (&old, &new)
        } else {
            fs::remove_dir(&old).unwrap();
            (&new, &old)
        };
        assert!(failure.is_err());
        assert_eq!(liner.last_time(), start);
        assert!(liner.rotation(&start).is_none());
        assert_eq!(liner.rotation(&late).unwrap().1, Some(23));
        assert!(!old.exists() && !new.exists());

        // A flush exposes the installed path without triggering another rotation.
        liner.flush();
        assert_eq!(fs::read(selected).unwrap(), b"");
        assert!(!other.exists());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_release_installs_the_new_writer_before_unwinding() {
    // 0x476f8e1 and 0x476fb20 install the replacement without committing
    // its date or publishing the sample. Force a lazy append open to fail.
    use std::panic::AssertUnwindSafe;
    let root = std::env::temp_dir().join(format!("daily-replace-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let day = at("2024-02-29 00:00:00");
    let next = at("2024-03-01 00:00:00");
    let mut writer = DailyLiner::open(root.to_str().unwrap(), "retry", || day, || unreachable!());
    let dir = root.join("data/retry");
    fs::create_dir(dir.join("20240229")).unwrap();
    let mut encoded = false;
    let failure = catch_unwind(AssertUnwindSafe(|| {
        writer.write_line(&next, |_| {
            encoded = true;
            Ok::<_, ()>(())
        });
    }));
    assert!(failure.is_err());
    assert!(!encoded);
    assert_eq!(writer.last_time(), day);
    assert!(writer.rotation(&day).is_none());
    assert!(writer.rotation(&next).is_some());
    assert!(!dir.join("20240301").exists());
    writer.flush();
    assert_eq!(fs::read(dir.join("20240301")).unwrap(), b"");
    writer.write_record(&next, b"ok");
    assert_eq!(writer.last_time(), next);
    drop(writer);
    assert_eq!(fs::read(dir.join("20240301")).unwrap(), b"ok");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn panicking_encoder_commits_rotation_but_skips_timestamp_and_partial_bytes() {
    use std::panic::AssertUnwindSafe;
    let root = std::env::temp_dir().join(format!("daily-encode-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let day = at("2024-03-01 00:00:00");
    let late = at("2024-02-29 23:59:59");
    let mut writer = DailyLiner::open(root.to_str().unwrap(), "encode", || day, || unreachable!());
    let failure = catch_unwind(AssertUnwindSafe(|| {
        writer.write_line(&late, |bytes| -> Result<(), ()> {
            bytes.resize(129, b'x');
            panic!("interrupted encoder");
        });
    }));
    assert!(failure.is_err());
    assert_eq!(writer.last_time(), day);
    assert!(writer.rotation(&late).is_none());
    writer.write_line(&late, |bytes| {
        bytes.extend_from_slice(b"next");
        Ok::<_, ()>(())
    });
    assert_eq!(writer.last_time(), late);
    drop(writer);
    assert_eq!(
        fs::read(root.join("data/encode/20240229")).unwrap(),
        b"next\n"
    );
    fs::remove_dir_all(root).unwrap();
}
