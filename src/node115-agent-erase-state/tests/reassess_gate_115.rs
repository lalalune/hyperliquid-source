#![cfg(feature = "tracker")]
//! Node #115 reassess clock gate (`0x2bed270`, twin `0x54c7b10`), executed on the target bytes
//! (research/work-items/RE-001-i3914-l1-shared-reassess-gate-exec) and replayed through
//! `reassess_due`.
use node115_agent_erase_state::{Moment, reassess_due};

const VECTORS: &str = include_str!("reassess_gate_vectors.tsv");

fn moment(s: &str) -> Moment {
    let v: Vec<i64> = s.split('.').map(|x| x.parse().unwrap()).collect();
    Moment::new(v[0] as i32, v[1] as u32, v[2] as u32).expect("valid moment")
}

#[test]
fn reassess_gate_matches_115() {
    let (mut runs, mut skips) = (0, 0);
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 6, "row {line}");
        let chain: u8 = f[2].parse().unwrap();
        let due = reassess_due(chain, moment(f[3]), moment(f[4]));
        let want = match f[5] {
            "run" => true,
            "skip" => false,
            other => panic!("decision {other}"),
        };
        assert_eq!(due, want, "row {line}");
        if want {
            runs += 1;
        } else {
            skips += 1;
        }
    }
    assert!(
        runs > 100 && skips > 100,
        "both outcomes covered: {runs} {skips}"
    );
}

#[test]
fn action_epoch_previous_skips_only_the_first_testnet_minute() {
    let epoch = Moment::new(719_163, 0, 0).unwrap();
    for second in [0, 59, 60, 43_200, 86_399] {
        let now = Moment::new(739_000, second, 0).unwrap();
        assert_eq!(reassess_due(2, epoch, now), second >= 60);
        for chain in [0, 1, 3] {
            assert!(reassess_due(chain, epoch, now));
        }
    }
}
