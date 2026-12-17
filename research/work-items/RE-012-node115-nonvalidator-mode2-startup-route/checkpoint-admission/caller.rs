// Input decoder adapted from RE-012-node115-local-status-round/compare.rs (MIT).
//! Check synthetic status rounds against #115 instruction projections on stdin.
use node_runtime::{
    LocalAbciCheckpoint,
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
        if !roots {
            continue;
        }
        let chain = node_runtime::Chain::Sandbox;
        let ready = hl_node::cli::NonValidatorGossip {
            listener: (),
            artifacts: node_runtime::GossipArtifacts::load(chain, |_| unreachable!()).unwrap(),
            gossip: node_runtime::gossip_config::GossipStartup::Fixed(
                node_runtime::GossipConfigInner::default_for_chain(chain, ips).unwrap(),
            ),
        };
        let mut replies = replies.into_iter();
        let mut queried = false;
        let decision = ready
            .check_checkpoint(
                &mut checkpoint,
                age,
                |ip, timeout| {
                    queried = true;
                    let (peer, status) = replies.next().unwrap();
                    assert_eq!(peer, ip);
                    assert_eq!(timeout, Duration::from_secs(10));
                    Ok(status)
                },
                |_| panic!("unexpected retry"),
            )
            .unwrap();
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
        let result = if queried {
            assert!(replies.next().is_none());
            format!("{decision:?}")
        } else {
            assert_eq!(decision, node_runtime::LocalStateDecision::UseLocal);
            "Immediate".to_owned()
        };
        assert_eq!(result, fields.next().unwrap(), "{line}");
        assert!(fields.next().is_none());
        count += 1;
    }
    assert!(count == 717);
    println!("{count} projected rows agree");
}
