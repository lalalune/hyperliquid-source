use insert::journal::{Book, Storage};
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    for row in data.chunks_exact(64) {
        let v = |i: usize| usize::from_le_bytes(row[i * 8..i * 8 + 8].try_into().unwrap());
        let storage = [
            Storage::Journal(Book::A),
            Storage::Journal(Book::B),
            Storage::Slab,
        ][v(0)];
        let old = v(1);
        let result = v(2);
        let expected = match storage.growth(old) {
            None => [0, 0, 0, old, 0],
            Some(g) if result == 0 => [1, g.bytes, 8, old, 0],
            Some(g) => [2, g.bytes, 0, g.capacity, result],
        };
        assert_eq!(expected, [v(3), v(4), v(5), v(6), v(7)]);
    }
    assert_eq!(data.len(), 3 * 9 * 2 * 64);
}
