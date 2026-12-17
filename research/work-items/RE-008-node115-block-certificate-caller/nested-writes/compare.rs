use node115_certificate_caller::NestedScratch;
use node115_nested_certificate_decision::{Output::*, Rejection::*, Verdict::*};
fn main() {
    let expected = std::fs::read("work/i3926-stores").unwrap();
    let mut rows = expected.chunks_exact(72);
    for seed in 0..256 {
        let image =
            |base: usize| -> [u8; 72] { std::array::from_fn(|i| (seed + base + i * 13) as u8) };
        let data = image(11);
        let [a, b, c, d]: [u64; 4] =
            std::array::from_fn(|i| u64::from_le_bytes(data[i * 8..i * 8 + 8].try_into().unwrap()));
        let scratch = NestedScratch {
            lookup: image(75),
            mismatch: image(150),
        };
        for (index, result) in [
            Behind,
            Unequal,
            Continue,
            Forwarded(Rejected(QuorumNotReached)),
            Forwarded(Rejected(BadSignature)),
            Forwarded(Accepted),
            OutOfOrder {
                f30: a,
                f38: b,
                f40: c,
            },
            Mismatch {
                cert: [a, b],
                ctx: [c, d],
            },
            Forwarded(Rejected(NoStakeSet { round: a })),
            Forwarded(Rejected(UnknownSigner {
                address: data[..20].try_into().unwrap(),
            })),
            Diverges {
                current: [c, d],
                observed: [a, b],
            },
        ]
        .iter()
        .enumerate()
        {
            let mut out = image(0);
            let tag = scratch.write(&mut out, result);
            let want = rows.next().unwrap();
            assert_eq!(out, want, "seed {seed} case {index}");
            assert_eq!(tag, (index != 10).then_some(want[0]));
        }
    }
    assert_eq!(expected.len(), 2816 * 72);
    println!("2816/2816 nested outputs and return states");
}
