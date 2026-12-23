use ring::{
    flat::{Key, Map},
    prune::Levels,
};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut data = bytes.chunks_exact(8);
    assert!(data.remainder().is_empty());
    let mut next = || {
        data.next()
            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
    };
    while let Some(cap) = next() {
        let mut word = || next().unwrap();
        let (head, len) = (word(), word());
        let key = Key(word(), word() as u32);
        let cache = (word(), word());
        let expected = (word(), word());
        let mut rows = Map::with_capacity(cap as usize);
        for _ in 0..head {
            rows.push_back((Key(0, 0), 0));
        }
        for _ in 0..head {
            rows.pop_front();
        }
        for _ in 0..len {
            rows.push_back((Key(word(), word() as u32), word()));
        }
        assert_eq!(
            rows.as_slices().1.len(),
            (head + len).saturating_sub(cap) as usize
        );
        let tree = Levels::Tree(rows.iter().copied().collect());
        for levels in [Levels::Flat(rows), tree] {
            assert_eq!(levels.insert_input(key, cache), expected);
        }
    }
}
