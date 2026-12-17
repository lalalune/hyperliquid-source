use std::io::{self, BufRead};

mod fixture {
    #[allow(dead_code)]
    mod code {
        include!("../tick-caller/tick.rs");

        pub fn evaluate(line: &str) -> u64 {
            let mut words = line.split_whitespace().map(|w| w.parse::<usize>().unwrap());
            let mut take = || words.next().unwrap();
            let pair = take();
            let seeds = [take() as u64, take() as u64];
            let token = take() as u64;
            let rows: Vec<_> = (0..take()).map(|_| [token, take() as u64, token]).collect();
            let n = take();
            let mut storage: Vec<_> = (0..n).map(|_| take()).collect();
            storage.reverse();
            let controls: Vec<_> = words.map(|x| u8::try_from(x).unwrap()).collect();
            if rows.len() >= 2 {
                assert!(n.is_power_of_two() && controls.len() >= n + 15);
                assert!(controls[..n].contains(&255));
                assert!(n <= 128);
            }
            storage.resize(n + controls.len().div_ceil(8), 0);
            // One allocation for the reverse-indexed words and unaligned groups.
            // No reallocation or mutation after taking the control pointer.
            let ctrl = unsafe {
                let p = storage.as_mut_ptr().add(n).cast::<u8>();
                p.copy_from_nonoverlapping(controls.as_ptr(), controls.len());
                p
            };
            let meta = Meta {
                pairs: vec![[!token; 4], [token, !token, !token, !token]],
                other: [0; 6],
                table: Table {
                    rows,
                    ctrl,
                    mask: n.saturating_sub(1),
                    other: [0; 2],
                },
                seeds,
            };
            // Mask bounds every load. Empty and singleton paths never use ctrl.
            unsafe { std::hint::black_box(tick)(&meta, pair) }
        }
    }
    pub use code::evaluate;
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().unwrap();
        println!("panic {}:{}", loc.line(), loc.column());
    }));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if let Ok(value) = std::panic::catch_unwind(|| fixture::evaluate(&line)) {
            println!("{value}");
        }
    }
}
