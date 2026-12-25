use node115_claim_rewards::LedgerBackend;
use std::panic::catch_unwind;

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for fail in [false, true] {
        for bits in 0..1024 {
            let name = format!("logs//hourly/20240229/{bits}");
            let result = catch_unwind(|| {
                LedgerBackend::<u64>::prepare(
                    name.clone(),
                    |s| {
                        assert_eq!(s, name);
                        print!("prepare");
                        if fail { Err(1) } else { Ok(()) }
                    },
                    || {
                        print!(" interval");
                        f64::from_bits(bits)
                    },
                )
            });
            if let Ok(b) = result {
                assert_eq!(name, b.name);
                print!(
                    " {} {} {}",
                    b.interval.to_bits(),
                    b.buffer.is_none() as u8,
                    b.last_flush.is_none() as u8
                );
            }
            println!();
        }
    }
}
