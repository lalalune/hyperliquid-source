use node115_agent_erase_state::{Moment, consume_pending};
use node115_nonce_key_decode::{
    sequence::pending::{main_map::read_agent_tracker, removal_time},
    tuple::Record,
};
use std::io::{self, BufRead};

fn key(k: u8) -> [u8; 20] {
    let mut a = [7; 20];
    a[19] = k;
    a
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u8> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let (mut t, _) =
            read_agent_tracker(b"[[],[],[]]", 0, 10, &mut vec![], |_, _, _| None).unwrap();
        let l = &mut t.agents.linked;
        let mut protect = std::collections::BTreeSet::new();
        for k in [3, 1, 4, 2, 5] {
            if v[0] & (1 << k) != 0 {
                l.agent_to_user.push((key(k), key(8)));
            }
            l.state.nonces.push(Record {
                key: key(k),
                values: vec![k as u64],
            });
            if v[1] & (1 << k) != 0 {
                protect.insert(key(k));
            }
        }
        let day = removal_time(b"1970-01-01T0:0:0").unwrap().0;
        for owner in 0..4 {
            let mut set = std::collections::BTreeSet::new();
            for c in v[2..].chunks_exact(5).filter(|c| c[0] == owner) {
                let d = if c[2] == 0 {
                    removal_time(b"-1-01-01T0:0:0").unwrap().0
                } else if c[2] == 2 {
                    removal_time(b"1970-01-02T0:0:0").unwrap().0
                } else {
                    day
                };
                set.insert((key(c[1]), (d, c[3] as u32, c[4] as u32)));
            }
            l.state.pending.push((key(owner), set));
        }
        consume_pending(&mut t, Moment::new(719163, 10, 10).unwrap(), &protect);
        let l = t.agents.linked;
        let mut out = Vec::new();
        for (o, set) in l.state.pending {
            out.push(100 + o[19]);
            for (a, (d, s, n)) in set {
                out.extend([a[19], (1 + d.cmp(&day) as i8) as u8, s as u8, n as u8]);
            }
        }
        out.push(200);
        out.extend(l.agent_to_user.iter().map(|r| r.0[19]));
        out.push(201);
        for r in l.state.nonces {
            assert_eq!(r.values, [r.key[19] as u64]);
            out.push(r.key[19]);
        }
        println!("{out:?}");
    }
}
