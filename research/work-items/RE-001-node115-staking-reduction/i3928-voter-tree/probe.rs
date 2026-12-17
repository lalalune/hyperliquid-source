use node115_staking_projection::profiles::vote::store::quorum::{
    pair_quorum, weighted::ring_quorum,
};
use std::io::{self, Read};
fn main() {
    let mut buf = [0; 24576];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut buf).is_ok() {
        let mut rows = [[0; 4]; 2];
        for (v, b) in rows[0].iter_mut().zip(buf.chunks_exact(8)) {
            *v = u64::from_le_bytes(b.try_into().unwrap());
        }
        let mut members = [0; 48];
        members[0] = 1;
        members[8] = 1;
        members[24] = 1;
        pair_quorum(&rows, 77, |_, s| {
            ring_quorum(
                &members,
                s,
                |p| {
                    if p == 1 {
                        Some(&[0; 104])
                    } else {
                        buf.get(p.checked_sub(0x600000000)? as usize..)
                    }
                },
                |_, keys| {
                    for key in keys {
                        for b in key {
                            print!("{b:02x}");
                        }
                    }
                    println!();
                    false
                },
            )
            .unwrap_or_else(|| {
                println!("invalid");
                false
            })
        })
        .unwrap();
    }
}
