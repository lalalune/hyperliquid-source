//! Negative control: only the &ConsensusStage vtable user.
#[derive(Debug)]
pub struct Info { pub height: u64, pub chain: cnlib::ConsensusStage }
fn main() {
    let i = Info { height: std::hint::black_box(7), chain: std::hint::black_box(cnlib::ConsensusStage::VoteBlock) };
    println!("{:?}", std::hint::black_box(&i));
}
