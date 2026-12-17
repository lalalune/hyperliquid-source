use node115_nonce_key_decode::sequence::pending::main_map::read_agent_tracker;
use std::io::{self, BufRead};
fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let input = &row[2..];
        let mode = row.as_bytes()[0] - 48;
        let depth = row.as_bytes()[1] - 48;
        match read_agent_tracker(input.as_bytes(), mode, depth, &mut Vec::new(), |s, m, d| {
            assert_eq!(m, mode);
            let levels = s.first()?.checked_sub(b'0')?;
            assert_eq!(d, if mode == 0 { depth - levels } else { depth });
            Some(1)
        }) {
            Err(e) => println!("{e:?}"),
            Ok((tracker, n)) => {
                assert_eq!(&input[n..], "!");
                let state = tracker.agents;
                assert_eq!(state.user_to_main_agent.len(), 1);
                let (user, main) = &state.user_to_main_agent[0];
                assert_eq!(
                    (*user, main.address, main.valid_until),
                    ([0; 20], [0xab; 20], None)
                );
                assert_eq!(state.linked.agent_to_user, [([0xab; 20], [0; 20])]);
                let links = state.linked.state;
                assert_eq!(links.nonces.len(), 1);
                assert_eq!(links.nonces[0].key, [0; 20]);
                assert_eq!(links.nonces[0].values, [7, 9]);
                assert_eq!(links.pending.len(), 1);
                assert_eq!(links.pending[0].0, [0; 20]);
                let (agent, (date, s, f)) = links.pending[0].1.first().unwrap();
                assert_eq!((*agent, *s, *f), ([0xab; 20], 0, 0));
                print!("{date} ");
                for (user, items) in tracker.user_to_extra_agents {
                    for b in user {
                        print!("{b:02x}")
                    }
                    for item in items {
                        print!(":{}", item.name);
                        for b in item.agent.address {
                            print!("{b:02x}")
                        }
                        if let Some((d, s, f)) = item.agent.valid_until {
                            print!("/{d}/{s}/{f}")
                        }
                    }
                    print!(" ");
                }
                println!();
            }
        }
    }
}
