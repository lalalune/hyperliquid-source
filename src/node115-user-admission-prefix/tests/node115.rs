use node115_user_admission_prefix::{classify, Frontier, Input, Observation};
// RE-001-user-admission-prefix-115, 0x2c77640. Stop before comparison.
#[test]
fn empty_child_descent_preserves_output_and_encoded_two_preempts_it() {
    let mut descriptor = [0; 99];
    let run = |descriptor: &[u8; 99]| {
        classify(
            &Input {
                descriptor,
                active: 0,
                mode: 0,
                budget: 0,
                aux: 0,
                height: 2,
                counts: &[0, 3],
                identity: [0; 20],
                context: [0; 12],
            },
            0xa5,
        )
    };
    assert_eq!(
        run(&descriptor),
        Some(Observation {
            output: [0xa5; 16],
            frontier: Frontier::Compare {
                encoded: 0,
                node: 1,
                height: 1,
                remaining_bytes: 60
            }
        })
    );
    descriptor[..8].copy_from_slice(&0x8000000000000001u64.to_le_bytes());
    let mut output = [0xa5; 16];
    output[..2].copy_from_slice(&[0x92, 0]);
    assert_eq!(
        run(&descriptor),
        Some(Observation {
            output,
            frontier: Frontier::Returned
        })
    );
}
