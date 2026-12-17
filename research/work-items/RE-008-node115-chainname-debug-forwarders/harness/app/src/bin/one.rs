//! Negative control: only the &ChainName vtable user.
#[derive(Debug)]
pub struct Info { pub height: u64, pub chain: cnlib::ChainName }
fn main() {
    let i = Info { height: std::hint::black_box(7), chain: std::hint::black_box(cnlib::ChainName::Testnet) };
    println!("{:?}", std::hint::black_box(&i));
}
