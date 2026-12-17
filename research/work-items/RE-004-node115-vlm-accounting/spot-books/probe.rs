use node115_fees::{
    spot_books::Book, spot_index::SpotIndex, spot_routes::SpotRoutes, vlm::SpotQuote,
};
use std::io::stdin;

fn main() {
    let mut pairs = [[0; 32]; 2];
    pairs[0][0] = 1;
    pairs[1][0] = 2;
    let routes = SpotRoutes {
        first: &[],
        second: &[],
        records: &[],
        metadata: &[[0; 344]; 3],
        pairs: &pairs,
        lists: &[&[], &[0], &[1]],
    };
    let idx = [SpotIndex {
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    }; 3];
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let mode = words.next().unwrap();
        let mut book = || Book {
            keys: std::array::from_fn(|_| words.next().unwrap().parse().unwrap()),
            stored: words.next().unwrap().parse().unwrap(),
        };
        let books = [book(), book()];
        let members = |token| {
            assert_eq!(token, 1);
            match mode {
                "0" => Some([1, 2]),
                "1" => Some([2, 1]),
                "2" => None,
                _ => panic!(),
            }
        };
        let price = routes.book_price(0, &books, members);
        let value = match routes.book_value(&idx, &books, members, 1, 199).unwrap() {
            SpotQuote::Missing => -2,
            SpotQuote::Converted(None) => -1,
            SpotQuote::Converted(Some(v)) => v as i128,
        };
        println!("{price} {value}");
    }
}
