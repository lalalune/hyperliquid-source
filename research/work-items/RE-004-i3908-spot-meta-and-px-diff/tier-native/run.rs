use gate::{Order, Status};
use std::{
    io::BufRead,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
use tier::{Meta, Output, Rows};
static TRACE: AtomicUsize = AtomicUsize::new(0);
#[unsafe(no_mangle)]
fn special(owner: &[u8; 20]) -> bool {
    assert_eq!(TRACE.swap(1, Relaxed), 0);
    node115_assets::quantity_source::SPECIAL.contains(owner)
}
#[unsafe(no_mangle)]
unsafe fn resolve(meta: &Meta, id: u32) -> Output<'_> {
    assert_eq!(id, 57);
    assert!(TRACE.swap(2, Relaxed) < 2);
    unsafe { meta.output() }
}
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        let address = f.next().unwrap();
        let owner =
            std::array::from_fn(|i| u8::from_str_radix(&address[2 * i..2 * i + 2], 16).unwrap());
        let mut next = || f.next().unwrap().parse::<u64>().unwrap();
        let kind = next();
        let value = next();
        let factor = next();
        let px = next();
        let worst = next();
        let lots = next();
        let mut rows = vec![(0, [0, 0, 0, value | 0xff00]), (1, [0, 0, 0, 255 - value])];
        let storage = match kind {
            0 => Rows::Ring(Default::default()),
            1 => Rows::Tree(Default::default()),
            2 => {
                let mut ring = std::collections::VecDeque::with_capacity(4);
                ring.push_front(rows[0]);
                ring.push_back(rows[1]);
                Rows::Ring(ring)
            }
            3 => {
                rows.extend((2..200).map(|i| (i, [255; 4])));
                Rows::Tree(rows.into_iter().rev().collect())
            }
            _ => Rows::Ring(rows.into()),
        };
        let mut universe = [[0u32; 8]; 2];
        universe[1][6] = 57;
        let meta = Meta::fixture(&universe, &storage);
        // All raw fixture pointers refer to live, immutable storage in this iteration.
        let plain = unsafe { tier::tier(&meta, &None, 40001, factor) };
        assert_eq!(TRACE.swap(0, Relaxed), 2);
        let cap = unsafe { tier::tier(&meta, &Some(owner), 40001, factor) };
        assert_eq!(TRACE.swap(0, Relaxed), 2);
        let row = Order {
            worst,
            effective: px,
            asset: 40001,
            lots,
            factor,
            owner,
        };
        let status = match unsafe { gate::gate(&meta, &row) } {
            Ok(()) => "1a2".to_owned(),
            Err(Status::Overflow) => "6d".to_owned(),
            Err(Status::Tier(v)) => format!("6c {:016x}", v.to_bits()),
            _ => unreachable!(),
        };
        println!("{plain} {cap} {} {status}", TRACE.swap(0, Relaxed));
    }
}
