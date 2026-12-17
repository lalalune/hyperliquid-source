//! Node #115 lock readers at 0x2a51460 and 0x4fc08b0 and writer at
//! 0x4fcc810. The first recovery deliberately publishes the replacement.
use net_utils::WireSignature;
use node_runtime::{Chain, GossipArtifact, GossipArtifacts, NodeError, StateQuorum};

fn address(value: &str) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[19] = value.parse().unwrap();
    bytes
}

fn policy(index: u64, rows: &str, bits: &str) -> GossipArtifact {
    let signers = rows
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|entry| {
            let (k, v) = entry.split_once('=').unwrap();
            (address(k), address(v))
        })
        .collect();
    GossipArtifact {
        index,
        signers,
        fraction: f64::from_bits(u64::from_str_radix(bits, 16).unwrap()),
        oqf: None,
    }
}

#[test]
fn vote_snapshot_outlives_artifact_replacement() {
    let data = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-artifact-snapshot/cases.tsv"
    );
    let mut total = 0;
    let mut changes = 0;
    let row = |id: u8| {
        (
            address(&id.to_string()),
            WireSignature::from_bytes(std::array::from_fn(|i| id.wrapping_add(i as u8))),
        )
    };
    let left = [row(1), row(2)];
    let right = [row(7)];
    for (i, line) in data.lines().skip(1).enumerate() {
        let cols: Vec<_> = line.split('\t').collect();
        let first: Vec<[u8; 20]> = cols[2]
            .split(',')
            .map(|s| std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()))
            .collect();
        let current = GossipArtifacts::load(Chain::Testnet, |chain| {
            assert_eq!(chain, Chain::Testnet);
            Ok(policy(77, cols[3], cols[4]))
        })
        .unwrap();
        let mut replacement = Some(policy(78, cols[6], cols[7]));
        for col in [9, 11] {
            let mut calls = Vec::new();
            let ok = StateQuorum::Maps {
                left: &left,
                right: &right,
            }
            .check_current(&current, |s| {
                if let Some(next) = replacement.take() {
                    assert!(
                        current
                            .refresh(78, |chain, index| {
                                assert_eq!((chain, index), (Chain::Testnet, 78));
                                Ok(next)
                            })
                            .unwrap()
                    );
                }
                let id = s.to_bytes()[0];
                assert_eq!(*s, row(id).1);
                calls.push(id);
                Some(match id {
                    1 | 2 => first[usize::from(id) - 1],
                    7 => address("7"),
                    _ => panic!("unknown recovery"),
                })
            });
            let expected: Vec<u8> = cols[col + 1]
                .split(',')
                .map(|x| x.parse().unwrap())
                .collect();
            assert_eq!(calls, expected, "case {i}");
            assert_eq!(if ok { "68" } else { "61" }, cols[col], "case {i}");
            assert_eq!(current.snapshot().index, 78);
        }
        changes += usize::from(cols[9] != cols[11]);
        total += 1;
    }
    assert_eq!(total, 616);
    assert!(changes > 0);
}

#[test]
fn constructor_and_refresh_keep_chain_and_index_boundaries() {
    for chain in [Chain::Local, Chain::Sandbox] {
        let state = GossipArtifacts::load(chain, |_| panic!()).unwrap();
        let policy = state.snapshot();
        assert!(policy.signers.is_empty());
        assert_eq!((policy.index, policy.fraction.to_bits()), (0, 0));
        assert!(!state.refresh(1, |_, _| panic!()).unwrap());
    }
    for chain in [Chain::Testnet, Chain::Mainnet] {
        let err = NodeError::Config("unavailable".into());
        assert_eq!(
            GossipArtifacts::load(chain, |_| Err(err.clone())).unwrap_err(),
            err
        );
        let state =
            GossipArtifacts::load(chain, |_| Ok(policy(1 << 63, "7=7", "3fd8000000000000")))
                .unwrap();
        for stale in [0, (1 << 63) - 1, 1 << 63] {
            assert!(!state.refresh(stale, |_, _| panic!()).unwrap());
        }
        assert_eq!(state.refresh(u64::MAX, |_, _| Err(err.clone())), Err(err));
        assert_eq!(
            state.refresh(u64::MAX, |_, _| Ok(policy(17, "", "0"))),
            Err(NodeError::Config(format!(
                "invalid index: 17 != {}",
                u64::MAX
            )))
        );
        let unchanged = state.snapshot();
        assert_eq!((unchanged.index, unchanged.fraction), (1 << 63, 0.375));
        assert_eq!(unchanged.signers[&address("7")], address("7"));
        assert!(
            state
                .refresh(u64::MAX, |_, index| Ok(policy(
                    index,
                    "7=8",
                    "8000000000000000"
                )))
                .unwrap()
        );
        assert!(!state.refresh(u64::MAX, |_, _| panic!()).unwrap());
        let last = state.snapshot();
        assert_eq!(last.index, u64::MAX);
        assert_eq!(last.fraction.to_bits(), 1 << 63);
        assert_eq!(last.signers[&address("7")], address("8"));
    }
}
