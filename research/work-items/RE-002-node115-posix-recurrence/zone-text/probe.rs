mod posix_recurrence;
mod tz_info;
enum MappedLocalTime<T> {
    None,
    Single(T),
    Ambiguous(T, T),
}
fn main() {
    let mut counts = [0; 2];
    let mut samples = 0;
    let mut verify = |text: &[u8]| {
        for ext in [false, true] {
            let zone = posix_recurrence::PosixOffset::parse(text, ext);
            counts[zone.is_some() as usize] += 1;
            // All samples belong to civil year 2024. Include EST/EDT gap and fold edges.
            for t in [
                1704067200, 1710036000, 1710036001, 1710037800, 1710053999, 1710054000, 1720000000,
                1730595600, 1730597400, 1730599200, 1730613599, 1730613600, 1735689599,
            ] {
                let observed =
                    zone.map(|z| (z.offset_at_utc(t).unwrap(), z.offset_at_local(t).unwrap()));
                assert_eq!(
                    observed,
                    tz_info::expected(text, ext, t),
                    "{text:?} ext={ext} t={t}"
                );
                samples += 1;
                if zone.is_none() {
                    break;
                }
            }
        }
    };
    for name in [
        "A", "AB", "EST", "abcdefg", "ABCDEFGH", "<+03>", "<123>", "<A->", "<AA!>", "<XYZ",
        "<a-b+c>",
    ] {
        for offset in [
            "",
            "0",
            "+0",
            "-0:30",
            "5",
            "-11:45:59",
            "24:59:59",
            "-24:59:59",
            "25",
            "1:60",
            "5:2:60",
            "--1",
            "0000005",
        ] {
            for dst in [
                "", "EDT", "EDT4", "<+04>-4", "EDT+24", "EDT25", "XY", "EDT6", "EDT5",
            ] {
                for tail in [
                    "",
                    ",M3.2.0,M11.1.0",
                    ",J60/-1,J300/26",
                    ",300,59",
                    ",1,2,",
                    ",0",
                    ",0,366",
                ] {
                    verify(format!("{name}{offset}{dst}{tail}").as_bytes());
                }
            }
        }
    }
    verify(b"ABC0\xff");
    println!(
        "rejected={} accepted={} comparisons={samples} mismatches=0",
        counts[0], counts[1]
    );
}
