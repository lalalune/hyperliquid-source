#[path = "../../../src/node115-scalar-reduction/overlap.rs"]
mod scalar;
use std::io::{self, Read, Write};

fn main() {
    let mut cases = Vec::new();
    io::stdin().read_to_end(&mut cases).unwrap();
    assert_eq!(cases.len() % 130, 0);
    let mut out = io::BufWriter::new(io::stdout().lock());
    for case in cases.chunks_exact_mut(130) {
        let dst = usize::from(case[0]);
        let flag = (case[1] != 255).then_some(usize::from(case[1]));
        let memory = &mut case[2..];
        let snapshot = node115_scalar_reduction::reduce_be(memory[48..80].try_into().unwrap());
        scalar::reduce_into(memory, 48, dst, flag).unwrap();
        out.write_all(memory).unwrap();
        for limb in snapshot.limbs {
            out.write_all(&limb.to_le_bytes()).unwrap();
        }
    }
    out.flush().unwrap();
}
