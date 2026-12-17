//! Keeps two collectors and several users of the error's drop glue.

mod first;
mod prices;
mod second;

use error::Error;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn error(which: usize) -> Error {
    match which {
        0 => Error::E62(String::new()),
        1 => Error::E1([1; 20]),
        _ => Error::E82("other".into()),
    }
}

fn main() {
    let oracle = prices::Oracle { rows: Vec::new() };
    let books = books::Books { rows: Vec::new() };
    let meta = prices::PerpMeta { rows: Vec::new(), words: [0; 7], dex: 0 };
    let _ = black_box(first::collect(black_box(&oracle), black_box(&books), black_box(&meta)));
    let _ = black_box(second::collect(black_box(&oracle), black_box(&books), black_box(&meta)));
    drop(black_box(error(black_box(1))));
    drop(black_box(error(black_box(2))));
    let _ = black_box(prices::discard(black_box(Err(error(black_box(1))))));
    let _ = black_box(error::succeeded(black_box(Err(error(black_box(1))))));
    prices::discard_both(error(black_box(1)), error(black_box(0)));
}

#[cfg(test)]
mod tests {
    use super::{first, prices::*, second};
    use books::{Book, Books};
    use rust_decimal::Decimal;

    /// Each book is the best bid, the best ask and the last price.
    fn collect(dex: u64, oracle: &[u64], books: &[[u64; 3]], decimals: &[u8]) -> Vec<Prices> {
        let rows = oracle.iter().map(|&price| OracleRow { price, rest: [0; 11] });
        let oracle = Oracle { rows: rows.collect() };
        let rows = books.iter().map(|&[bid, ask, last]| Book {
            best: [bid, ask],
            words: [0; 31],
            last,
            rest: [0; 2],
        });
        let books = Books { rows: rows.collect() };
        let rows = decimals.iter().map(|&size_decimals| PerpRow {
            words: [0; 3],
            bytes: [0; 5],
            size_decimals,
            pad: [0; 2],
        });
        let meta = PerpMeta { rows: rows.collect(), words: [0; 7], dex };
        let prices = first::collect(&oracle, &books, &meta);
        assert_eq!(prices, second::collect(&oracle, &books, &meta));
        prices
    }

    #[test]
    fn gives_both_prices_of_every_asset() {
        let prices = |oracle: &str, book: &str| Prices {
            oracle: Some(oracle.parse::<Decimal>().unwrap()),
            book: Some(book.parse::<Decimal>().unwrap()),
            other: None,
        };
        assert_eq!(
            collect(3, &[123_456, 0], &[[10, 30, 20], [0, 0, 7]], &[2, 6]),
            [prices("12.3456", "0.002"), prices("0", "7")]
        );
        assert_eq!(collect(0, &[7], &[], &[]), []);
    }

    #[test]
    #[should_panic(expected = "index out of bounds: the len is 1 but the index is 1")]
    fn rejects_a_missing_oracle_row() {
        collect(0, &[1], &[[1; 3]; 2], &[0, 0]);
    }

    #[test]
    #[should_panic(expected = "index out of bounds: the len is 0 but the index is 0")]
    fn rejects_a_missing_book() {
        collect(0, &[1], &[], &[0]);
    }

    #[test]
    #[should_panic(expected = "attempt to subtract with overflow")]
    fn rejects_seven_size_decimals() {
        collect(0, &[1], &[[1; 3]], &[7]);
    }
}
