use node115_claim_rewards::LedgerBackend;

fn main() {
    for len in 0..=8 {
        for mut sequence in 0..625 {
            let mut b = LedgerBackend::prepare("ledger".into(), |_| Ok::<_, ()>(()), || 1.);
            b.buffer = Some(((0..len).collect(), false, 73));
            let mut calls = Vec::new();
            b.post_flush::<&str>(
                |_, _| unreachable!(),
                |fd, suffix| {
                    assert_eq!(*fd, 73);
                    calls.push(suffix[0]);
                    let op = sequence % 5;
                    sequence /= 5;
                    match op {
                        0 => Ok(suffix.len()),
                        1 => Ok(1),
                        2 => Ok(0),
                        3 => Err(4),
                        _ => Err(5),
                    }
                },
            );
            let (left, flag, _) = b.buffer.unwrap();
            assert!(!flag);
            println!("{calls:?} {left:?}");
        }
    }
}
