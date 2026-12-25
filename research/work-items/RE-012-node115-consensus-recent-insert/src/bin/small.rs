include!("../common.rs");

inst!(SMALL: u64, [u32; 3]);

fn main() {
    SMALL::keep();
}
