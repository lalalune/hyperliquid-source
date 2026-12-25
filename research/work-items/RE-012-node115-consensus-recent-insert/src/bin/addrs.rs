include!("../common.rs");

inst!(ADDRS: ([u8; 20], u64), [u64; 4]);

fn main() {
    ADDRS::keep();
}
