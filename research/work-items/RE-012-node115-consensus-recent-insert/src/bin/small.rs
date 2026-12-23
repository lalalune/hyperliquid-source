include!("../common.rs");

inst!(SMALL: u64, [u32; 3]);

fn main() {
    black_box(up::push as fn(&mut VecDeque<u64>, u64));
    SMALL::keep();
}
