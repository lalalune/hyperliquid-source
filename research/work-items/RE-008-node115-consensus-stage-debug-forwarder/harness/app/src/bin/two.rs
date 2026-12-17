//! Two users of the name tables in one module: a derived struct Debug whose last field
//! is formatted through the &ConsensusStage vtable, and a direct dyn Debug of ConsensusStage.
#[derive(Debug)]
pub struct Info { pub height: u64, pub chain: cnlib::ConsensusStage }
fn main() {
    let i = Info { height: std::hint::black_box(7), chain: std::hint::black_box(cnlib::ConsensusStage::VoteBlock) };
    println!("{:?}", std::hint::black_box(&i));
    let d: &dyn std::fmt::Debug = std::hint::black_box(&i.chain);
    println!("{:?}", d);
}
