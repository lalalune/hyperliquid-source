//! Reference prices for a pair of spot assets.
use crate::books::Books;

/// Two pairs through one closure type, which keeps `<[usize; 2]>::map` out of line.
#[inline(never)]
pub fn pair_px(books: &Books, skip: &usize, a: u64, b: u64, x: [usize; 2], y: [usize; 2]) -> [[Result<u64, u8>; 2]; 2] {
    let f = move |asset: usize| {
        let px = books[asset].mark;
        if asset == *skip {
            Ok(px)
        } else {
            hl_re006_ob_ext::adjust_px(a, asset, px, b).map(|(_, x)| x.get())
        }
    };
    [x.map(f), y.map(f)]
}
