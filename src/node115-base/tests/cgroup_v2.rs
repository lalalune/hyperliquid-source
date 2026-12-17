use node115_base::{cgroup_v2::quota_from_cpu_max, cpu_quota::publish_quota};
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn quota_text_feeds_the_existing_publication_step() {
    let cache = AtomicU64::new(9);
    for (text, expected) in [
        ("max 100000\n", None),
        ("0 100000\n", None),
        ("250000 100000\n", Some(3)),
        ("+0400000 100000 extra\r\nmax 1", Some(4)),
        ("900000 100000", Some(6)),
    ] {
        let previous = cache.load(Ordering::Relaxed);
        let parsed = quota_from_cpu_max(text);
        assert_eq!(publish_quota(&cache, parsed.as_ref(), 6), expected);
        assert_eq!(cache.load(Ordering::Relaxed), expected.unwrap_or(previous));
    }
}

#[test]
fn tokens_are_unsigned_and_separated_by_one_ascii_space() {
    for text in [
        "",
        "4",
        " 4 2",
        "4  2",
        "4\t2",
        "4\u{2003}2",
        "-1 2",
        "+ 2",
        "4 +",
        "4 0",
        "4 2\r",
        "4\n4 2",
        "4 18446744073709551616",
        "18446744073709551616 2",
    ] {
        assert!(quota_from_cpu_max(text).is_none(), "{text:?}");
    }
    for (text, quota) in [
        ("2 2", 1),
        ("3 2\r\n", 2),
        ("0 2", 0),
        ("18446744073709551615 1", u64::MAX),
    ] {
        assert_eq!(quota_from_cpu_max(text).unwrap().rounded_quota, quota);
    }
}
