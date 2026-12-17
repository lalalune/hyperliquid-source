#![cfg(feature = "json")]
use node115_latency_ema_projection::{line::*, Row, Tracker, Trackers};

#[test]
fn projected_frames() {
    let values = [
        -0.0,
        1.0,
        1e-5,
        1e-6,
        1e16,
        f64::from_bits(1),
        f64::MAX,
        f64::NAN,
        f64::INFINITY,
        -42.0,
        0.25,
    ];
    let inputs = Trackers::Tree(
        (0..65)
            .map(|i| {
                (
                    [i; 20],
                    Tracker {
                        prefix: [0; 16],
                        numerator: values[i as usize % values.len()],
                        denominator: 1.0,
                        tail: [0; 72],
                    },
                )
            })
            .collect(),
    );
    for n in [0, 1, 64, 65] {
        let rows = inputs
            .build_rows(&(0..n).map(|i| [i; 20]).collect())
            .unwrap();
        assert_eq!(matches!(rows, Rows::Large(_)), n > 64);
        for (stamp, date) in [
            ([0xfd402a, 0, 0], "2026-01-02T00:00:00"),
            ([0xfa03c4, 45296, 123000000], "2000-02-29T12:34:56.123"),
            ([0xfc16e3, 86399, 1000001000], "2016-12-31T23:59:60.000001"),
            ([0xffffe01b, 1, 1], "-0001-01-01T00:00:01.000000001"),
        ] {
            let frame = String::from_utf8(rows.json_line(stamp).unwrap()).unwrap();
            assert!(frame.starts_with(&format!("[\"{date}\",[")));
            assert_eq!(frame.matches("0x").count(), n as usize);
            assert!(!frame.contains("null"));
            if n > 0 {
                assert!(frame.contains("\",-0.0]"));
            }
            print!("frame {frame}");
        }
    }
}

#[test]
fn invalid_clock_and_unprojected_nonfinite() {
    let rows = Rows::Small(
        [Row {
            key: [0xab; 20],
            value: f64::NEG_INFINITY,
        }]
        .into(),
    );
    for bad in [[0, 0, 0], [0xfd402a, 86400, 0], [0xfd402a, 0, 1000000000]] {
        assert!(rows.json_line(bad).is_none());
    }
    assert_eq!(
        rows.json_line([0xfd402a, 0, 0]).unwrap(),
        format!(
            "[\"2026-01-02T00:00:00\",[[\"0x{}\",null]]]\n",
            "ab".repeat(20)
        )
        .as_bytes()
    );
}
