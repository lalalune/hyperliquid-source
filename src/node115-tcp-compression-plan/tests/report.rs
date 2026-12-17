use node115_tcp_compression_plan::{Error, Plan, plan};

#[test]
fn report_survives_wire_failure_and_inner_prefix_truncation() {
    let n = 1u64 << 32;
    let Plan::Compress(p) = plan(n, 4002).unwrap() else {
        panic!()
    };
    assert_eq!(p.inner_prefix(), [0; 4]);
    for selected in [n - 1, n, n + 1] {
        let mut reports = Vec::new();
        let result =
            p.finish_reporting(0, selected - 4, |raw, encoded| reports.push((raw, encoded)));
        assert_eq!(reports, [(n, selected)]);
        if selected < n {
            assert_eq!(result.unwrap().header, [255, 255, 255, 255, 1]);
        } else {
            assert_eq!(result, Err(Error::WireLength));
        }
    }
}

#[test]
fn report_uses_clamped_length_and_skips_early_failures() {
    let Plan::Compress(p) = plan(1025, 4002).unwrap() else {
        panic!()
    };
    for (tag, k, error) in [
        (1, u64::MAX, Error::CodecFailure),
        (0, u64::MAX - 3, Error::PrefixOverflow),
    ] {
        assert_eq!(p.finish_reporting(tag, k, |_, _| panic!()), Err(error));
    }
    for (k, expected) in [
        (0, 4),
        (1146, 1150),
        (1147, 1151),
        (1148, 1151),
        (u64::MAX - 4, 1151),
    ] {
        let mut report = None;
        let frame = p
            .finish_reporting(0, k, |a, b| report = Some((a, b)))
            .unwrap();
        assert_eq!(report, Some((1025, expected)));
        assert_eq!(frame.selected_len, expected);
    }
}
