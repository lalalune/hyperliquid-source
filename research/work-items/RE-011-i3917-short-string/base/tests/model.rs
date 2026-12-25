//! One test, because the map is a static. The matched source against the reconstruction in src/node115-shortstring-intern and its corpus.
use base::short_string::{known, short_string};
use node115_shortstring_intern::{CACHE_INSERT_MAX_LEN, KeyCache};

const CORPUS: &str = include_str!("../../../RE-001-node115-shortstring-intern-cid-key/corpus.txt");

#[test]
fn keys_lengths_and_the_limit_of_the_map_agree() {
    let mut model = KeyCache::new();
    let mut rows = 0;
    for line in CORPUS.lines().filter(|line| line.starts_with("KEY ")) {
        let field: Vec<&str> = line.split(' ').collect();
        let hex = if field[1] == "-" { "" } else { field[1] };
        let bytes = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let name = &String::from_utf8(bytes).unwrap();
        let want = u128::from_str_radix(field[3], 16).unwrap();
        for _ in 0..2 {
            assert_eq!((short_string(name), model.key_for(name).key), (want, want), "{name}");
        }
        assert_eq!(known(), model.len());
        rows += 1;
    }
    assert_eq!(rows, 263);
    for i in 0..CACHE_INSERT_MAX_LEN + 5 {
        let name = format!("a long name with number {i}");
        assert_eq!(short_string(&name), model.key_for(&name).key);
        assert_eq!(known(), model.len());
    }
    assert_eq!(known(), CACHE_INSERT_MAX_LEN + 1);
    assert_eq!(short_string("a long name that no longer fits"), model.key_for("a long name that no longer fits").key);
    assert_eq!(known(), CACHE_INSERT_MAX_LEN + 1);
    // The length is counted in bytes.
    let eight = "\u{e9}".repeat(8);
    assert_eq!(short_string(&eight), u128::from_le_bytes(eight.as_bytes().try_into().unwrap()));
    assert_ne!(short_string(&(eight.clone() + "\0")), short_string(&eight));
}
