//! RE-006 trailing order description. Allocator projection from RE-006-i3915-children.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
#[path = "../../../research/work-items/RE-004-i3908-b5-prices-at-precision/harness/l1/src/meta.rs"]
pub mod meta;
use meta::SpotMeta;
use std::num::NonZeroU64;
#[cfg(test)]
mod amount;
use amount::Amount;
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
static SCALE: [f64; 256] = {
    let mut t = [1.; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = 10. * t[i - 1];
        i += 1;
    }
    t
};
#[unsafe(no_mangle)]
pub fn trailing(order: &Order, spot: usize, meta: &SpotMeta) -> String {
    let price = |n: u64| Amount(n as f64 / SCALE[meta.px_decimals(spot) as usize]);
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
    use meta::{SpotInfo, TokenInfo};
    use std::mem::{offset_of, size_of};
    fn book(sz: u8, wei: u8) -> SpotMeta {
        let token = |sz_decimals, wei_decimals| TokenInfo {
            pad00: [0; 6],
            name: String::new(),
            sz_decimals,
            wei_decimals,
            pad4a: [0; 270],
        };
        SpotMeta {
            spot_infos: vec![SpotInfo {
                tokens: [1, 0],
                rest: [0; 2],
            }],
            token_infos: vec![token(7, wei), token(sz, 8)],
        }
    }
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
        assert_eq!(size_of::<SpotInfo>(), 32);
        assert_eq!(size_of::<TokenInfo>(), 344);
        assert_eq!(offset_of!(TokenInfo, sz_decimals), 72);
        assert_eq!(offset_of!(TokenInfo, wei_decimals), 73);
    }
    #[test]
    fn activation_and_best_are_independent() {
        let m = book(2, 5);
        assert_eq!(
            trailing(&order(false, 1, 0, 1, 0), 0, &m),
            "Activation below 0.001, retracement 0, best waiting"
        );
        assert_eq!(
            trailing(&order(true, 10000, 3010, 1, 275), 0, &m),
            "Activation above 10, retracement 0.275, best 3.01"
        );
        assert_eq!(
            trailing(&order(false, 0, 10, 0, 1250), 0, &m),
            "Activation immediate, retracement 1.25%, best 0.01"
        );
    }
    #[test]
    fn no_pair_needed_for_two_sentinels_and_percent() {
        let m = book(2, 5);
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
    fn rounding_and_scale_limits() {
        assert_eq!(
            trailing(&order(false, 0, u64::MAX, 0, 7), 0, &book(9, 9)),
            "Activation immediate, retracement 0.006999999999999999%, best 18446744073709552000"
        );
        assert!(
            trailing(&order(true, 0, 1, 1, 1), 0, &book(0, 255))
                .contains(&format!("best 0.{}", "0".repeat(253)))
        );
    }
    #[test]
    fn metadata_failures() {
        for row in [
            order(false, 1, 0, 0, 0),
            order(false, 0, 1, 0, 0),
            order(false, 0, 0, 1, 0),
        ] {
            let mut m = book(2, 5);
            assert!(std::panic::catch_unwind(|| trailing(&row, 1, &m)).is_err());
            for i in 0..2 {
                m.spot_infos[0].tokens[i] = 2;
                assert!(std::panic::catch_unwind(|| trailing(&row, 0, &m)).is_err());
                m = book(2, 5);
            }
            assert!(std::panic::catch_unwind(|| trailing(&row, 0, &book(5, 4))).is_err());
        }
    }
}
