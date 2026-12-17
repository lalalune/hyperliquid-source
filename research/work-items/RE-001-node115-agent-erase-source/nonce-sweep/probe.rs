use node115_agent_erase_state::nonce::prune_nonces;
use node115_nonce_key_decode::{sequence::pending::main_map::read_agent_tracker, tuple::Record};
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut rows = line.split('|');
        let mut date = rows.next().unwrap().split_whitespace();
        let now = (
            date.next().unwrap().parse().unwrap(),
            date.next().unwrap().parse().unwrap(),
            date.next().unwrap().parse().unwrap(),
        );
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 9, &mut vec![], |_, _, _| None).unwrap();
        for (i, row) in rows.enumerate() {
            t.agents.linked.state.nonces.push(Record {
                key: [i as u8; 20],
                values: row.split_whitespace().map(|n| n.parse().unwrap()).collect(),
            });
        }
        prune_nonces(&mut t, now);
        let mut out = vec![];
        for row in t.agents.linked.state.nonces {
            out.extend([u64::from(row.key[0]), row.values.len() as u64]);
            out.extend(row.values);
        }
        println!("{out:?}");
    }
}
