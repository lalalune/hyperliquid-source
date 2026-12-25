use node115_modify_window_admission::transfer::{move_selected_amount, MovementFailure::*};
use std::cell::RefCell;

fn main() {
    for available in [0, 7, u64::MAX] {
        for cap in [[0, 0], [1, 0], [1, 5], [1, 9], [2, 1], [3, u64::MAX - 1]] {
            for src in 0..4 {
                for dst in 0..4 {
                    for mask in 0..8 {
                        let events = RefCell::new(Vec::new());
                        let endpoint = |mode, idx| if mode == 0 { None } else { Some(idx) };
                        let result = move_selected_amount(
                            available,
                            cap,
                            42,
                            endpoint(src, 4),
                            endpoint(dst, 9),
                            |i| {
                                events.borrow_mut().push(format!("read{i}"));
                                match if i == 4 { src } else { dst } {
                                    1 => None,
                                    2 => Some(42 + (1 << 32)),
                                    3 => Some(42),
                                    _ => unreachable!(),
                                }
                            },
                            |i, to, amount| {
                                let bit = if to {
                                    1
                                } else if i == 9 {
                                    2
                                } else {
                                    4
                                };
                                events
                                    .borrow_mut()
                                    .push(format!("{i}.{}.{amount}", to as u8));
                                if mask & bit != 0 {
                                    0x1a2 + bit
                                } else {
                                    0x1a2
                                }
                            },
                        );
                        let label = match result {
                            Ok(amount) => format!("ok{amount}"),
                            Err(Bounds) => "bounds".into(),
                            Err(TokenMismatch) => "mismatch".into(),
                            Err(ToSpot(n)) => format!("to{n}"),
                            Err(FromSpot(n)) => format!("from{n}"),
                        };
                        println!(
                            "{available} {} {} {src} {dst} {mask} {label} {}",
                            cap[0],
                            cap[1],
                            events.into_inner().join(",")
                        );
                    }
                }
            }
        }
    }
}
