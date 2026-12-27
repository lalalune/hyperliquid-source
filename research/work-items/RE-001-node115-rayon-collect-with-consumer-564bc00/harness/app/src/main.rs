#![forbid(unsafe_code)]

use std::hint::black_box;
use std::mem::MaybeUninit;
use ext::{collect_with_consumer, Ctx, Item70, Map, Row90, Slice168, VecIntoIter, Zip};

#[inline(never)]
fn run_collect(ctx: &Ctx, sl: &[Slice168], items: Vec<Item70>) -> Vec<MaybeUninit<Row90>> {
    assert_eq!(sl.len(), items.len());
    let len = Ord::min(sl.len(), items.len());
    let pi = Map {
        base: Zip {
            a: sl,
            b: VecIntoIter { vec: items },
        },
        map_op: move |(i, (s, it)): (usize, (&Slice168, Item70))| Row90 {
            tag: (i as u16) ^ (s.0[0] as u16) ^ it.tag ^ (ctx.0 as u16),
            _pad: [0u8; 0x8e],
        },
    };
    let mut v = Vec::new();
    collect_with_consumer(&mut v, len, |consumer| pi.drive(consumer));
    v
}

fn main() {
    let ctx = black_box(Ctx(42));
    let sl: Vec<Slice168> = Vec::new();
    let items: Vec<Item70> = Vec::new();
    let out = run_collect(&ctx, black_box(&sl), black_box(items));
    black_box(out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn layouts_and_collect_smoke() {
        assert_eq!(size_of::<Row90>(), 0x90);
        assert_eq!(align_of::<Row90>(), 0x10);
        assert_eq!(size_of::<Item70>(), 0x70);
        assert_eq!(size_of::<Slice168>(), 0x168);
        let ctx = Ctx(7);
        let out0 = run_collect(&ctx, &[], Vec::new());
        assert_eq!(out0.len(), 0);
        let sl = vec![Slice168([1u64; 0x2d]), Slice168([2u64; 0x2d])];
        let items = vec![
            Item70 { tag: 0x1a2, _pad: [0u8; 0x6e] },
            Item70 { tag: 0x1a2, _pad: [0u8; 0x6e] },
        ];
        let out2 = run_collect(&ctx, &sl, items);
        assert_eq!(out2.len(), 2);
    }
}
