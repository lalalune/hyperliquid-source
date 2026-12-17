use action_wire::eip712::{ChainSelector, ProposalCategory};
use action_wire::user::{ContainerMode, DataMode, GovernanceValue, UserAction, UserSignedAction};

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn compare(
    log: &str,
    cases: usize,
    failures: usize,
    fixture: impl for<'a> Fn(&[&str], &'a [u8]) -> UserSignedAction<'a>,
) {
    let mut rows = log
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .peekable();
    let mut counts = (0, 0);
    while let Some(row) = rows.next() {
        if row[0] != "wire" {
            continue;
        }
        let mode = match row[1] {
            "0" => ContainerMode::Array,
            "1" => ContainerMode::Map,
            _ => panic!(),
        };
        let pool = row
            .get(5)
            .filter(|v| **v != "-")
            .map_or_else(Vec::new, |v| bytes(v));
        let signed = fixture(&row, &pool);
        let body = signed.governance().unwrap();
        let expected = bytes(row[3]);
        assert_eq!(
            signed.encode(mode, DataMode::Binary).unwrap(),
            expected[3..]
        );
        let mut stops = Vec::new();
        while rows.peek().is_some_and(|r| r[0] == "stop") {
            stops.push(rows.next().unwrap());
        }
        counts.0 += 1;
        counts.1 += stops.len();
        for stop in 0..=stops.len() {
            let mut out = b"XYZ".to_vec();
            let mut calls = 0;
            let result = body.try_append(&mut out, mode, |buf, v| {
                let row = &stops[calls];
                calls += 1;
                assert_eq!(calls, row[1].parse().unwrap());
                assert_eq!(buf.len(), row[2].parse().unwrap());
                match v {
                    GovernanceValue::Text(s) => {
                        assert_eq!(s.as_bytes(), bytes(row[3].strip_prefix('s').unwrap()))
                    }
                    GovernanceValue::Unsigned(n) => {
                        assert_eq!(n, row[3].strip_prefix('u').unwrap().parse().unwrap())
                    }
                }
                if calls == stop {
                    return Err(calls);
                }
                v.append(buf).unwrap();
                Ok(())
            });
            if stop == 0 {
                assert_eq!(result, Ok(()));
                assert_eq!(calls, stops.len());
                assert_eq!(out, expected);
            } else {
                assert_eq!(result, Err(stop));
                assert_eq!(calls, stop);
                assert_eq!(
                    out,
                    expected[..stops[stop - 1][2].parse::<usize>().unwrap()]
                );
            }
        }
    }
    assert_eq!(counts, (cases, failures));
}

#[test]
fn proposal_inner_failures() {
    let log=include_str!("../../../research/work-items/RE-005-node115-action-named-wire/gov-propose-inner/target.log");
    compare(log, 20, 128, |row, _| {
        let k: usize = row[2].parse().unwrap();
        let mut id = [0; 32];
        id[0] = k as u8;
        if k % 2 == 1 {
            id[31] = k as u8;
        }
        UserSignedAction {
            signature_chain_id_le: id,
            chain: ChainSelector::from_byte((k % 4) as u8).unwrap(),
            action: UserAction::GovPropose {
                title: &"TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT"[..31 + k % 2],
                description: &"DD"[..k % 3],
                category: [
                    ProposalCategory::Accelerated,
                    ProposalCategory::Constitutional,
                    ProposalCategory::Ecosystem,
                    ProposalCategory::Electoral,
                ][(k + 1) % 4],
                nonce: [
                    0,
                    127,
                    128,
                    255,
                    256,
                    65535,
                    65536,
                    u32::MAX as u64,
                    1 << 32,
                    u64::MAX,
                ][k],
            },
        }
    });
}

#[test]
fn vote_inner_failures() {
    use action_wire::eip712::VoteChoice;
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/gov-vote-inner/target.log"
    );
    compare(log, 12, 76, |row, _| {
        let k: usize = row[2].parse().unwrap();
        let mut chain_id = [0; 32];
        chain_id[0] = k as u8;
        UserSignedAction {
            signature_chain_id_le: chain_id,
            chain: ChainSelector::from_byte((k % 4) as u8).unwrap(),
            action: UserAction::GovVote {
                id: std::array::from_fn(|i| (i * k) as u8),
                choice: [VoteChoice::Yes, VoteChoice::No, VoteChoice::Abstain][k % 3],
                nonce: [127, 128, 65535, 65536, 1 << 32, u64::MAX][k],
            },
        }
    });
}

#[test]
fn parent_dispatch_to_scalar_writers() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/governance-dispatch/target.log"
    );
    compare(log, 32, 204, |row, pool| {
        let record = bytes(row[2]);
        let base = u64::from_str_radix(row[4].strip_prefix("0x").unwrap(), 16).unwrap();
        let signed = UserSignedAction::from_governance_record(&record, |ptr, len| {
            let start = usize::try_from(ptr.checked_sub(base)?).ok()?;
            std::str::from_utf8(pool.get(start..)?.get(..len)?).ok()
        })
        .unwrap();
        for cut in 0..record.len() {
            assert!(
                UserSignedAction::from_governance_record(&record[..cut], |_, _| panic!()).is_none()
            );
        }
        for pos in [0, 7, record.len() - 2, record.len() - 1] {
            let mut bad = record.clone();
            bad[pos] = 255;
            assert!(UserSignedAction::from_governance_record(&bad, |_, _| panic!()).is_none());
        }
        if !pool.is_empty() {
            assert!(UserSignedAction::from_governance_record(&record, |_, _| Some("")).is_none());
            let mut bad = record.clone();
            bad[16..24].fill(255);
            assert!(UserSignedAction::from_governance_record(&bad, |_, _| panic!()).is_none());
        }
        signed
    });
}
