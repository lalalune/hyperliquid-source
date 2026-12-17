use node115_agent_erase_state::{Moment, sweep_agents};
use node115_nonce_key_decode::sequence::pending::{
    main_agent::{ExtraAgent, MainAgent},
    main_map::read_agent_tracker,
    removal_time,
};
use std::io::BufRead;
fn main() {
    let now = Moment::new(719163, 10, 10).unwrap();
    let at = removal_time(b"1970-01-01T0:0:10.000000010").unwrap();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u8> = line
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let owners = (1..=3)
            .filter(|k| v[0] >> k & 1 == 1)
            .map(|k| [k; 20])
            .collect();
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
        let agent = |i: usize| MainAgent {
            address: [i as u8; 20],
            valid_until: match v[i] {
                0 => None,
                1 => Some(((-1).try_into().unwrap(), 10, 10)),
                2 => Some((at.0, 9, 99)),
                3 => Some((at.0, 10, 9)),
                4 => Some(at),
                5 => Some((at.0, 10, 11)),
                _ => Some((at.0, u32::MAX, 0)),
            },
        };
        for k in 1..=3 {
            t.agents
                .user_to_main_agent
                .push(([k; 20], agent(k as usize)));
            t.user_to_extra_agents.push((
                [k; 20],
                (2 * k + 2..=2 * k + 3)
                    .map(|i| ExtraAgent {
                        name: i.to_string(),
                        agent: agent(i as usize),
                    })
                    .collect(),
            ));
        }
        let l = &mut t.agents.linked;
        for k in (1..=10).rev() {
            let owner = v[k + 9];
            if owner != 0 {
                l.agent_to_user.push(([k as u8; 20], [owner; 20]));
            }
        }
        l.state.pending.push(([2; 20], [([1; 20], at)].into()));
        sweep_agents(&mut t, &owners, now, at);
        let mut out: Vec<u32> = t
            .agents
            .user_to_main_agent
            .iter()
            .map(|r| u32::from(r.1.address[0]))
            .collect();
        for (o, rows) in t.user_to_extra_agents {
            out.push(100 + u32::from(o[0]));
            for r in rows {
                out.push(r.agent.address[0].into());
            }
        }
        for (o, rows) in t.agents.linked.state.pending {
            out.push(200 + u32::from(o[0]));
            for (k, d) in rows {
                assert_eq!(d.0, at.0);
                out.extend([u32::from(k[0]), d.1, d.2]);
            }
        }
        println!("{out:?}");
    }
}
