use std::collections::BTreeSet;
use weights::{stake, Key, Stakes};

#[repr(C)]
pub struct Config {
    pub prefix: [u64; 17],
    pub min: f64,
}
const _: () = assert!(std::mem::offset_of!(Config, min) == 136);

#[no_mangle]
pub fn quorum(config: &Config, s: &Stakes, signers: &BTreeSet<Key>) -> bool {
    if !stake(s, signers) {
        return false;
    }
    let x = config.min;
    let f = if x.is_finite() {
        let v = x.clamp(0.0, 0.7);
        if v == 0.0 {
            return true;
        }
        v
    } else {
        1.0
    };
    let n = signers.iter().filter(|&&k| s.members.contains(&k)).count();
    n as f64 > f * s.members.len() as f64
}

fn main() {
    std::hint::black_box(quorum as fn(&Config, &Stakes, &BTreeSet<Key>) -> bool);
}
