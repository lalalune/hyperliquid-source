include!("../common.rs");

inst!(HASHES: u64, [u64; 4]);

fn main() {
    black_box(up::push as fn(&mut VecDeque<u64>, u64));
    HASHES::keep();
}
