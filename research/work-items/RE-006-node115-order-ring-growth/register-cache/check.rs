use ring::{
    cache::register,
    flat::{Key, Map},
    prune::Levels,
};
use std::io::{self, Read};

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut cases = data.chunks_exact(0x110 + 48 + 40 + 48 + 16);
    assert!(cases.remainder().is_empty());
    for case in &mut cases {
        let order: &[u8; 0x110] = case[..0x110].try_into().unwrap();
        let input = &case[0x110..];
        let mut level = [0xa5; 0x70];
        level[0x20..0x50].copy_from_slice(&input[..48]);
        let got = register(&mut level, order, |state, copy, carry| {
            assert_eq!(copy, order);
            assert_eq!(carry, word(input, 48));
            copy.fill(0);
            state[0x20..0x30].copy_from_slice(&input[56..72]);
            word(input, 72)
        });
        assert_eq!(got, Some(word(input, 80)));
        assert_eq!(&level[0x20..0x50], &input[88..136]);
        let pair = (word(&level, 0x20), word(&level, 0x28));
        let args = Levels::Flat(Map::new()).insert_input(Key(0, 0), pair);
        assert_eq!(args, (word(input, 136), word(input, 144)));
    }
}
