use node115_claim_rewards::LedgerBackend;
use std::io::{self, Read, Write};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut out = Vec::new();
    for case in data.chunks_exact(32) {
        let interval = f64::from_le_bytes(case[..8].try_into().unwrap());
        let prev: [u8; 12] = case[8..20].try_into().unwrap();
        let now = case[20..].try_into().unwrap();
        let mut b = LedgerBackend::prepare("test".into(), |_| Ok::<_, ()>(()), || interval);
        b.last_flush = (prev != [0; 12]).then_some(prev);
        let mut calls = 0;
        b.submit_timed::<&str>(
            now,
            b"x\n",
            |_, _| Ok(()),
            |_, bytes| {
                assert_eq!(bytes, b"x\n");
                calls += 1;
                Err(5)
            },
        );
        assert_eq!(b.buffer.unwrap().0, b"x\n");
        out.push(calls);
        out.extend(b.last_flush.unwrap());
    }
    io::stdout().write_all(&out).unwrap();
}
