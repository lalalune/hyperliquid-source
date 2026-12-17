use node115_nonce_key_decode::sequence::pending::reverse::read_linked;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let input = line.unwrap();
        match read_linked(input.as_bytes(), 0, 6, &mut Vec::new(), |_, s, _, _| {
            s.starts_with(b"0").then_some(1)
        }) {
            Err(e) => println!("{e:?}"),
            Ok((linked, n)) => {
                assert_eq!(&input[n..], "!");
                assert_eq!(linked.state.nonces[0].values, [7, 9]);
                assert_eq!(linked.state.pending[0].1.len(), 1);
                for (agent, user) in linked.agent_to_user {
                    for byte in agent.into_iter().chain(user) {
                        print!("{byte:02x}");
                    }
                }
                println!();
            }
        }
    }
}
