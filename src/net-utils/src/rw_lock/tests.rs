use super::*;
use std::thread;

#[test]
fn acquisition_and_compute_have_different_names_and_limits() {
    for (access, name, acquire, compute) in [
        (Access::Read, "read", None, 0.5),
        (Access::Write, "write", Some(0.25), 0.25),
    ] {
        let rules = Rules::new("peers".into(), access, None, None);
        assert_eq!(access.to_string(), name);
        assert_eq!(
            rules.acquire(),
            Observer {
                name: format!("profiled_rw_lock/peers/acquire_{name}_all"),
                primary: 0.025,
                secondary: acquire,
            }
        );
        assert_eq!(
            rules.compute("lookup"),
            Observer {
                name: format!("profiled_rw_lock/peers/compute_{name}/lookup"),
                primary: 0.02,
                secondary: Some(compute),
            }
        );
    }
}

#[test]
fn slow_driver_override_is_for_one_action_on_writes_only() {
    let write = Rules::slow_abci("engine".into(), Access::Write);
    let read = Rules::slow_abci("engine".into(), Access::Read);
    let operation = "spawn_slow_abci_driver_apply_block";
    let hit = write.compute(operation);
    assert_eq!(hit.primary, 0.05);
    assert_eq!(hit.secondary, Some(0.35));
    assert_eq!(hit.name, format!("profiled_rw_lock/engine/{APPLY_BLOCK}"));
    let miss = read.compute(operation);
    assert_eq!((miss.primary, miss.secondary), (0.02, Some(0.5)));
    for other in [
        "",
        "spawn_slow_abci_driver_apply_bloc",
        "spawn_slow_abci_driver_apply_block/",
        APPLY_BLOCK,
    ] {
        let miss = write.compute(other);
        assert_eq!((miss.primary, miss.secondary), (0.02, Some(0.25)));
    }
    assert_eq!(write.acquire().primary, 0.025);
}

#[test]
fn both_map_representations_override_independently() {
    let tree = Limits::Large(std::collections::BTreeMap::from([("compute_read/a", 0.04)]));
    let mut ring = Limits::new();
    ring.insert("compute_read/b", 0.7);
    let rules = Rules::new("metrics".into(), Access::Read, Some(tree), Some(ring));
    let a = rules.compute("a");
    let b = rules.compute("b");
    assert_eq!((a.primary, a.secondary), (0.04, Some(0.5)));
    assert_eq!((b.primary, b.secondary), (0.02, Some(0.7)));
}

#[test]
fn writer_marker_and_reader_overlap_have_distinct_zero_semantics() {
    assert_eq!(nanos(Duration::ZERO), 0);
    assert_eq!(nanos(Duration::from_nanos(u64::MAX - 1)), u64::MAX - 1);
    assert_eq!(nanos(Duration::MAX), u64::MAX);
    assert_eq!(overlap(100, 200, 201), 1e-9);
    assert_eq!(overlap(200, 100, 201), 1e-9);
    assert_eq!(overlap(100, 200, 200), 0.);
    assert_eq!(overlap(200, 100, 199), 0.);
    assert_eq!(overlap(0, 1, 1_000_000_001), 1.);
}

#[test]
fn one_waiting_writer_can_overlap_two_reads() {
    let lock = ProfiledRwLock::with_tracking("peers", 0, Duration::from_secs(1));
    let tracking = lock.tracking.as_ref().unwrap();
    let named = ReadSite::Named("peer");
    let site = ReadSite::Caller(CodeLocation {
        fln: "peer",
        line: 0,
    });
    // Both readers hold the shared lock before the writer tries to enter.
    thread::scope(|scope| {
        lock.compute_read(named, |_| {
            lock.compute_read(site, |_| {
                scope.spawn(|| *lock.write() = 1);
                let start = Instant::now();
                while tracking.writer.load(Ordering::SeqCst) == 0 {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "writer did not publish its stamp"
                    );
                    thread::yield_now();
                }
            });
        });
    });
    assert_eq!(tracking.writer.load(Ordering::SeqCst), 0);
    assert_eq!(lock.blocked_writer_count(), 2);
    assert_eq!(lock.read_count(), 2);
    assert_eq!(lock.write_count(), 1);
    let (value, report) = lock.compute_write(|v| *v);
    assert_eq!(value, 1);
    let report = report.unwrap();
    assert_eq!(report.len(), 2);
    for key in [site, named] {
        assert_eq!(report[&key].count, 1);
        assert_eq!(report[&key].total_seconds, report[&key].max_seconds);
    }
    assert!(tracking.lock_samples().by_reader.is_empty());
    lock.compute_read(site, |_| {});
    assert_eq!(lock.blocked_writer_count(), 2);
}

#[test]
fn disabled_origin_runs_both_closures_without_a_report() {
    let lock = ProfiledRwLock::new("peers", 4);
    assert_eq!(lock.compute_read(ReadSite::Named("test"), |v| *v), 4);
    let (value, report) = lock.compute_write(|v| {
        *v += 1;
        *v
    });
    assert_eq!(value, 5);
    assert!(report.is_none());
    assert_eq!(lock.blocked_writer_count(), 0);
}

#[test]
fn empty_tick_consumes_the_deadline_and_accumulators_saturate() {
    let mut samples = Samples {
        by_reader: Delays::new(),
        cadence: Cadence::new(1.),
    };
    let epoch = chrono::DateTime::UNIX_EPOCH.naive_utc();
    assert!(samples.take_due(&epoch).is_none());
    let key = ReadSite::Named("scan");
    let entry = samples.by_reader.entry(key).or_default();
    entry.count = u64::MAX - 1;
    entry.add(2.);
    entry.add(0.5);
    assert!(
        samples
            .take_due(&(epoch + Duration::from_secs(1)))
            .is_none()
    );
    assert!(samples.take_due(&epoch).is_none());
    let report = samples
        .take_due(&(epoch + Duration::from_nanos(1_000_000_001)))
        .unwrap();
    assert_eq!(
        report[&key],
        WriterDelay {
            count: u64::MAX,
            total_seconds: 2.5,
            max_seconds: 2.
        }
    );
}

#[test]
fn writer_delay_add_matches_node115_saturation_and_sanitization() {
    let mut pos_inf = WriterDelay {
        count: 0,
        total_seconds: f64::MAX,
        max_seconds: 1.0,
    };
    pos_inf.add(f64::MAX);
    assert_eq!(pos_inf.count, 1);
    assert_eq!(pos_inf.total_seconds, u64::MAX as f64);
    assert_eq!(pos_inf.max_seconds, f64::MAX);

    let mut neg = WriterDelay::default();
    neg.add(-5.0);
    assert_eq!(neg.count, 1);
    assert_eq!(neg.total_seconds, 0.0);
    assert_eq!(neg.max_seconds, 0.0);

    let mut neg_inf = WriterDelay::default();
    neg_inf.add(f64::NEG_INFINITY);
    assert_eq!(neg_inf.count, 1);
    assert_eq!(neg_inf.total_seconds, 0.0);
    assert_eq!(neg_inf.max_seconds, 0.0);

    let mut nan_case = WriterDelay {
        count: 0,
        total_seconds: 1.5,
        max_seconds: 1.5,
    };
    nan_case.add(f64::NAN);
    assert_eq!(nan_case.count, 1);
    assert_eq!(nan_case.total_seconds, 0.0);
    assert!(nan_case.max_seconds.is_nan());
}

#[test]
fn check_target_field_widths() {
    assert_eq!(std::mem::size_of::<Rules>(), 0x60);
    assert_eq!(std::mem::offset_of!(Rules, access), 0x58);
    assert_eq!(std::mem::size_of::<(ReadSite, WriterDelay)>(), 0x30);
    #[cfg(feature = "profiled-lock")]
    assert_eq!(std::mem::size_of::<RwLock<u64>>(), 0x10);
}

#[test]
fn delay_report_keys_format_only_caller_locations() {
    let caller = |fln, line| ReadSite::Caller(CodeLocation { fln, line }).report_key();
    assert_eq!(caller("", 0), ":0");
    assert_eq!(caller("a//b.rs", 10), "a::b.rs:10");
    assert_eq!(
        caller("node/consensus/long/path/to/読者.rs", u32::MAX),
        "node:consensus:long:path:to:読者.rs:4294967295"
    );
    assert_eq!(ReadSite::Named("").report_key(), "");
    assert_eq!(ReadSite::Named("a//b.rs").report_key(), "a//b.rs");
    assert_eq!(caller("a/b", 1), ReadSite::Named("a:b:1").report_key());
}

#[test]
fn delay_report_collisions_follow_small_drain_order() {
    let caller = ReadSite::Caller(CodeLocation {
        fln: "a/b",
        line: 1,
    });
    let named = ReadSite::Named("a:b:1");
    let other = ReadSite::Named("a:b:2");
    let first = WriterDelay {
        count: 3,
        total_seconds: 6.,
        max_seconds: 4.,
    };
    let last = WriterDelay {
        count: 1,
        total_seconds: 0.5,
        max_seconds: 0.5,
    };
    for (a, b) in [(caller, named), (named, caller)] {
        let rows = delay_report([(a, first), (other, first), (b, last)]);
        assert_eq!(rows, [("a:b:1".into(), last), ("a:b:2".into(), first)]);
    }
    assert!(delay_report(Delays::new()).is_empty());
    let drained = Delays::from([(caller, first)]);
    assert_eq!(delay_report(drained), [("a:b:1".into(), first)]);
}

#[test]
fn delay_report_sorts_distinct_keys_across_the_dispatch_boundary() {
    for len in [20, 21] {
        let sites = (0..len).rev().map(|line| {
            let site = ReadSite::Caller(CodeLocation { fln: "p", line });
            (site, WriterDelay::default())
        });
        let rows = delay_report(sites);
        assert_eq!(rows.len(), len as usize);
        assert!(rows.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(rows[2].0, "p:10");
    }
}

#[test]
fn delay_report_keeps_the_last_drained_payload_at_21_sites() {
    // Three distinct map keys span both halves of the first large sort.
    let caller = |fln| ReadSite::Caller(CodeLocation { fln, line: 7 });
    let ties = [caller("a/b"), ReadSite::Named("a:b:7"), caller("a:b")];
    let names = [
        "", "a", "a\0", "a/b:7", "a:b:", "a:b:07", "a:b:6", "a:b:7\0", "a:b:70", "a:b:8", "aa",
        "b", "p:1", "p:10", "p:2", "x", "z", "é",
    ];
    let mut sites = names.map(ReadSite::Named).to_vec();
    sites.insert(0, ties[0]);
    sites.insert(9, ties[1]);
    sites.push(ties[2]);
    let ordered: Vec<_> = sites
        .into_iter()
        .enumerate()
        .map(|(i, site)| {
            let delay = WriterDelay {
                count: i as u64 + 2,
                total_seconds: 50. + i as f64,
                max_seconds: 40. - i as f64,
            };
            (site, delay)
        })
        .collect();

    let lock = ProfiledRwLock::with_tracking("peers", (), Duration::from_secs(1));
    let tracking = lock.tracking.as_ref().unwrap();
    tracking
        .lock_samples()
        .by_reader
        .extend(ordered.iter().copied());
    let drained = lock.compute_write(|_| ()).1.unwrap();
    assert_eq!(drained.len(), 21);
    assert_eq!(drained, ordered.iter().copied().collect());
    assert!(tracking.lock_samples().by_reader.is_empty());

    // Observe this drain once. Hash iteration has no fixed site priority.
    let mut expected: Vec<_> = names
        .map(|name| (name.to_owned(), drained[&ReadSite::Named(name)]))
        .into();
    let observed: Vec<_> = drained.into_iter().collect();
    let winner = observed
        .iter()
        .rfind(|(site, _)| ties.contains(site))
        .unwrap();
    expected.insert(7, ("a:b:7".into(), winner.1));
    assert_eq!(delay_report(observed), expected);

    // 0x476bf18 counts inputs before collapse. Both lengths yield 19 rows.
    expected[7].1 = ordered[9].1;
    assert_eq!(delay_report(ordered[..20].iter().copied()), expected);
    expected[7].1 = ordered[20].1;
    assert_eq!(delay_report(ordered.iter().copied()), expected);
    expected[7].1 = ordered[0].1;
    assert_eq!(delay_report(ordered.into_iter().rev()), expected);
}

#[test]
fn delay_report_compacts_entire_runs_including_owned_keys() {
    let mut rows = ["a", "a", "a", "b", "c", "c"]
        .into_iter()
        .enumerate()
        .map(|(i, key)| {
            let mut delay = WriterDelay::default();
            delay.add(i as f64);
            (key.to_owned(), delay)
        })
        .collect::<Vec<_>>();
    let winners = [2, 3, 5].map(|i| (rows[i].0.as_ptr(), rows[i].1));
    collapse_report_runs(&mut rows);
    assert_eq!(rows.len(), winners.len());
    for ((key, delay), winner) in rows.into_iter().zip(winners) {
        assert_eq!((key.as_ptr(), delay), winner);
    }
}

#[test]
fn delay_report_compares_full_byte_keys_and_preserves_winner_bits() {
    // At 0x477c71c and 0x477c7ec the length check precedes bcmp.
    // Preserve all three payload words, even for signed zero or NaN.
    let mut rows = Vec::new();
    collapse_report_runs(&mut rows);
    let mut expected = Vec::new();
    for (i, key) in ["", "a", "a\0", "a\0b", "a\0c", "é"]
        .into_iter()
        .enumerate()
    {
        let winner = WriterDelay {
            count: u64::MAX - i as u64,
            total_seconds: -0.0,
            max_seconds: f64::from_bits(0x7ff8_0000_0000_0001 + i as u64),
        };
        rows.push((key.to_owned(), WriterDelay::default()));
        rows.push((key.to_owned(), winner));
        expected.push((key, winner));
    }
    collapse_report_runs(&mut rows);
    assert_eq!(rows.len(), expected.len());
    for ((name, value), (key, winner)) in rows.into_iter().zip(expected) {
        assert_eq!(name, key);
        assert_eq!(value.count, winner.count);
        assert_eq!(
            value.total_seconds.to_bits(),
            winner.total_seconds.to_bits()
        );
        assert_eq!(value.max_seconds.to_bits(), winner.max_seconds.to_bits());
    }
}
