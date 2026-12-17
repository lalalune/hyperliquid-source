use node115_wrapped_u64_search::{probe_physical, Record};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let [stride, cap, head, len, query] = std::array::from_fn(|_| fields.next().unwrap());
        let layout = match stride {
            32 => Record::Bytes32,
            56 => Record::Bytes56,
            _ => unreachable!(),
        };
        let mut storage = vec![None; cap * stride];
        for (i, key) in fields.enumerate() {
            storage[((head + i) % cap) * stride] = Some(key as u64);
        }
        let mut trace = Vec::new();
        let r = probe_physical(layout, cap, head, len, query as u64, |offset| {
            trace.push(offset);
            storage[offset]
        })
        .unwrap();
        println!("{} {} {:?}", r.status, r.index, trace);
    }
}
