#![forbid(unsafe_code)]
//! Best price of each side of a book.
use orderbook_best_prices::SmallMap;
use std::hint::black_box;
use std::num::NonZeroU64;

/// Levels of one side. The key is a signed price whose absolute value is the
/// price, so that the best level of either side sorts first.
pub struct Side<L> {
    levels: SmallMap<i64, L>,
}
pub struct Book<L> {
    sides: [Side<L>; 2],
}
type Prices = [Option<NonZeroU64>; 2];

fn px(key: &i64) -> Option<NonZeroU64> {
    NonZeroU64::new(key.unsigned_abs())
}

impl<L> Side<L> {
    fn best_iter(&self) -> Option<NonZeroU64> {
        self.levels.iter().next().and_then(|(k, _)| px(k))
    }
    fn best_first(&self) -> Option<NonZeroU64> {
        self.levels.first().and_then(|(k, _)| px(k))
    }
}

impl<L> Book<L> {
    /// Steps the iterator in place (650 bytes).
    #[inline(never)]
    pub fn best_iter(&self) -> Prices {
        [self.sides[0].best_iter(), self.sides[1].best_iter()]
    }
    /// Goes through `SmallMap::first` (600 bytes).
    #[inline(never)]
    pub fn best_first(&self) -> Prices {
        [self.sides[0].best_first(), self.sides[1].best_first()]
    }
}

/// Opaque 128-byte levels of two distinct book types.
pub struct LevelA([u64; 16]);
pub struct LevelB([u32; 32]);

fn pin<L>(n: usize) {
    if n > 7 {
        let f: [fn(&Book<L>) -> Prices; 2] = [Book::best_iter, Book::best_first];
        black_box(f);
    }
}

fn main() {
    let n = std::env::args().count();
    pin::<LevelA>(n);
    pin::<LevelB>(n);
}
