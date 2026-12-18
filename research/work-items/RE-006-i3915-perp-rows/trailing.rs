//! RE-006 #3915. Perpetual condition. Format paths from the MIT spot trailing-text packet.
#![allow(dead_code)]
include!("market.rs");
use amount::Amount;
use std::num::NonZeroU64;
#[repr(C)]
pub struct Distance {
    mode: u32,
    value: u64,
}
#[repr(C)]
pub struct Order {
    prefix: [u8; 178],
    above: bool,
    gap: [u8; 5],
    distance: Distance,
    activation: Option<NonZeroU64>,
    best: Option<NonZeroU64>,
}
#[unsafe(no_mangle)]
pub fn trailing(order: &Order, i: usize, meta: &Meta) -> String {
    let price = |n: u64| Amount(price(meta, i, n));
    let direction = if order.above { "above" } else { "below" };
    let activation = match order.activation {
        Some(n) => format!("{} {}", direction, price(n.get())),
        None => "immediate".to_owned(),
    };
    let best = match order.best {
        Some(n) => price(n.get()).to_string(),
        None => "waiting".to_owned(),
    };
    let n = order.distance.value;
    let distance = match order.distance.mode {
        1 => price(n).to_string(),
        _ => std::fmt::format(format_args!("{}%", Amount(n as f64 / 100000. * 100.))),
    };
    format!(
        "Activation {}, retracement {}, best {}",
        activation, distance, best
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    fn order(above: bool, activation: u64, best: u64, mode: u32, value: u64) -> Order {
        Order {
            prefix: [0; 178],
            above,
            gap: [0; 5],
            activation: NonZeroU64::new(activation),
            best: NonZeroU64::new(best),
            distance: Distance { mode, value },
        }
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Order>(), 216);
        assert_eq!(offset_of!(Order, above), 0xb2);
        assert_eq!(offset_of!(Order, distance), 0xb8);
        assert_eq!(offset_of!(Distance, value), 8);
        assert_eq!(offset_of!(Order, activation), 0xc8);
        assert_eq!(offset_of!(Order, best), 0xd0);
    }
    #[test]
    fn activation_and_best_are_independent() {
        let m = meta();
        assert_eq!(
            trailing(&order(false, 1, 0, 1, 0), 10000, &m),
            "Activation below 0.001, retracement 0, best waiting"
        );
        assert_eq!(
            trailing(&order(true, 10000, 3010, 1, 275), 10000, &m),
            "Activation above 10, retracement 0.275, best 3.01"
        );
        assert_eq!(
            trailing(&order(false, 0, 10, 0, 1250), 10000, &m),
            "Activation immediate, retracement 1.25%, best 0.01"
        );
    }
    #[test]
    fn no_pair_needed_for_two_sentinels_and_percent() {
        let m = meta();
        assert_eq!(
            trailing(&order(true, 0, 0, 0, 0), usize::MAX, &m),
            "Activation immediate, retracement 0%, best waiting"
        );
        // The formatter tests a dword, unlike its caller's subsequent byte test.
        assert_eq!(
            trailing(&order(true, 0, 0, 257, 100000), 1, &m),
            "Activation immediate, retracement 100%, best waiting"
        );
    }

    #[test]
    fn price_lookups() {
        let mut m = meta();
        for t in [
            order(false, 1, 0, 0, 0),
            order(true, 0, 1, 0, 0),
            order(false, 0, 0, 1, 0),
        ] {
            assert!(std::panic::catch_unwind(|| trailing(&t, 10001, &m)).is_err());
            m.infos[0].scale = 7;
            assert!(std::panic::catch_unwind(|| trailing(&t, 10000, &m)).is_err());
        }
        m.infos[0].scale = 6;
        assert_eq!(
            trailing(&order(false, 0, u64::MAX, 0, 7), 10000, &m),
            "Activation immediate, retracement 0.006999999999999999%, best 18446744073709552000"
        );
    }
}
