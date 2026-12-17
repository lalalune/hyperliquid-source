//! Check synthetic status rounds against #115 instruction projections on stdin.
use node_runtime::{
    LocalAbciCheckpoint, LocalStatusPlan,
    net_utils::{GossipStatus, Hardfork},
};
use std::{
    io::{self, BufRead},
    net::Ipv4Addr,
    time::Duration,
};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_ascii_whitespace();
        let mut word = || fields.next().unwrap().parse::<u64>().unwrap();
        let roots = word() == 1;
        let age = Duration::new(word(), word() as u32);
        let mut checkpoint = LocalAbciCheckpoint {
            height: word(),
            round: word(),
            hardfork_height: word(),
            hardfork: Hardfork {
                version: word(),
                round: word(),
            },
            scheduled_freeze_height: (word() == 1).then(&mut word),
        };
        let mut ips = vec![];
        let mut replies = vec![];
        for _ in 0..word() {
            let ip = Ipv4Addr::from_bits(word() as u32);
            ips.push(ip);
            let reply = (word() == 1).then(|| GossipStatus {
                hardfork_height: word(),
                latest_height: word(),
                hardfork: Hardfork {
                    version: word(),
                    round: word(),
                },
                latest_consensus_round: (word() == 1).then(&mut word),
            });
            replies.push((ip, reply));
        }
        let plan = checkpoint.prepare(age, roots.then_some(&ips), || {
            assert!(!roots);
            ips.clone()
        });
        let expected = (word(), word(), word(), (word() == 1).then(&mut word));
        assert_eq!(
            (
                checkpoint.hardfork_height,
                checkpoint.hardfork.version,
                checkpoint.hardfork.round,
                checkpoint.scheduled_freeze_height
            ),
            expected,
            "{line}"
        );
        let mut replies = replies.into_iter();
        let result = match plan {
            LocalStatusPlan::UseLocal => "Immediate".to_string(),
            LocalStatusPlan::Query { local, peers } => {
                assert_eq!(peers, ips);
                assert_ne!(local.use_validator_ips, roots);
                let decision =
                    node_runtime::query_local_abci_state_once(local, &peers, |ip, timeout| {
                        let (peer, status) = replies.next().unwrap();
                        assert_eq!(peer, ip);
                        assert_eq!(timeout, Duration::from_secs(10));
                        Ok(status)
                    });
                assert!(replies.next().is_none());
                format!("{decision:?}")
            }
        };
        assert_eq!(result, fields.next().unwrap(), "{line}");
        assert!(fields.next().is_none());
        count += 1;
    }
    assert!(count > 0);
    println!("{count} projected rows agree");
}
