use node115_nonce_key_decode::sequence::pending::main_map::read_agents;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let input = &line[2..];
        let m = line.as_bytes()[0] - 48;
        let d = line.as_bytes()[1] - 48;
        match read_agents(
            input.as_bytes(),
            m,
            d,
            &mut Vec::new(),
            |field, s, mode, inner| {
                assert_eq!(mode, m);
                assert_eq!(
                    inner,
                    if m != 0 {
                        d
                    } else if field.is_some() {
                        d - 1
                    } else {
                        d - 4
                    }
                );
                s.starts_with(b"0").then_some(1)
            },
        ) {
            Err(e) => println!("{e:?}"),
            Ok((state, n)) => {
                assert_eq!(&input[n..], "!");
                assert_eq!(state.linked.state.nonces[0].values, [7, 9]);
                assert_eq!(state.linked.state.pending[0].1.len(), 1);
                assert_eq!(state.linked.agent_to_user, [([0xab; 20], [0; 20])]);
                for (user, value) in state.user_to_main_agent {
                    for b in user.into_iter().chain(value.address) {
                        print!("{b:02x}")
                    }
                    if let Some((date, s, f)) = value.valid_until {
                        print!("/{date}/{s}/{f}")
                    }
                    print!(" ");
                }
                println!();
            }
        }
    }
}
