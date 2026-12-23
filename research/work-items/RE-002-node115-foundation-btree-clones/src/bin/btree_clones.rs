//! Copies of nine kinds of tree.
use btree_clone_layouts::*;

fn main() {
    copies! {
        Bytes<20> => Pair<[u32; 3], u64>;
        Bytes<20> => Pair<[u32; 3], f64>;
        Bytes<20> => Pair<Bytes<21>, [u32; 3]>;
        Bytes<20> => Two<u64, [u64; 9]>;
        Bytes<20> => Record;
        Bytes<20> => Vec<OutOfLine<2>>;
        [u32; 3] => Vec<OutOfLine<41>>;
        [u64; 2] => Three<f64, [u32; 3], [u32; 3]>;
        Two<L1Map<u64, u64>, L1Map<Bytes<20>, u64>> => ();
    }
}
