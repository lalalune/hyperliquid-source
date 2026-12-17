use action_wire::{
    rmp_signable::DelayedActionRecord,
    user::{ContainerMode, DataMode, GovernanceValue},
};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn native_governance_inside_delayed_writer() {
    let log=include_str!("../../../research/work-items/RE-005-node115-delayed-action-wire/governance-handoff/target.log");
    let mut rows = log
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .peekable();
    let base = u64::from_str_radix(&rows.next().unwrap()[3][2..], 16).unwrap();
    let mut counts = (0, 0);
    while let Some(row) = rows.next() {
        if row[0] != "wire" {
            continue;
        }
        let flags: u8 = row[1].parse().unwrap();
        let mode = if flags & 1 == 0 {
            ContainerMode::Array
        } else {
            ContainerMode::Map
        };
        let data = if flags & 2 == 0 {
            DataMode::Binary
        } else {
            DataMode::Hex
        };
        let native = bytes(row[2]);
        let pool = if row[3] == "-" { vec![] } else { bytes(row[3]) };
        let resolve = |addr: u64, n: usize| {
            let offset = usize::try_from(addr.checked_sub(base)?).ok()?;
            std::str::from_utf8(pool.get(offset..)?.get(..n)?).ok()
        };
        let wire = bytes(row[4]);
        let mut stops = vec![];
        while rows.peek().is_some_and(|r| r[0] == "stop") {
            stops.push(rows.next().unwrap());
        }
        counts.0 += 1;
        counts.1 += stops.len();
        let min = if flags & 16 == 0 { 326 } else { 314 };
        for stop in 0..=stops.len() {
            let mut out = b"XYZ".to_vec();
            let mut calls = 0;
            let result = DelayedActionRecord::try_append_governance(
                &native[..min],
                resolve,
                &mut out,
                mode,
                data,
                |buf, v| {
                    let expected = &stops[calls];
                    calls += 1;
                    assert_eq!(buf.len(), expected[2].parse::<usize>().unwrap());
                    match v {
                        GovernanceValue::Text(s) => {
                            assert_eq!(s.as_bytes(), bytes(expected[3].strip_prefix('s').unwrap()))
                        }
                        GovernanceValue::Unsigned(n) => assert_eq!(
                            n,
                            expected[3]
                                .strip_prefix('u')
                                .unwrap()
                                .parse::<u64>()
                                .unwrap()
                        ),
                    }
                    if calls == stop {
                        return Err(bytes(expected[4]));
                    }
                    v.append(buf).unwrap();
                    Ok(())
                },
            );
            if stop == 0 {
                assert_eq!(result, Some(Ok(())));
                assert_eq!(calls, stops.len());
                assert_eq!(out, wire);
                let decoded = DelayedActionRecord::decode(&out[3..], data).unwrap();
                assert_eq!(decoded.encode(mode, data).unwrap(), wire[3..]);
            } else {
                let r = &stops[stop - 1];
                assert_eq!(calls, stop);
                assert_eq!(result, Some(Err(bytes(r[4]))));
                assert_eq!(out, wire[..r[2].parse().unwrap()]);
            }
        }
        let reject = |bad: &[u8]| {
            let mut prefix = vec![1];
            assert_eq!(
                DelayedActionRecord::try_append_governance(
                    bad,
                    resolve,
                    &mut prefix,
                    mode,
                    data,
                    |_, _| Err::<(), _>(1)
                ),
                None
            );
            assert_eq!(prefix, [1]);
        };
        reject(&native[..min - 1]);
        if native[16] == 0xb7 {
            let mut bad = native.clone();
            bad[32..40].fill(0);
            reject(&bad);
        }
        for pos in [1, 16, 292, 293] {
            let mut bad = native.clone();
            bad[pos] = 0xff;
            reject(&bad);
        }
    }
    assert_eq!(counts, (64, 408));
}
