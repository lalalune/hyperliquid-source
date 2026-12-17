use node115_user_admission_prefix::{classify, Frontier, Input, Observation};

const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn base_input<'a>(descriptor: &'a [u8; 99], counts: &'a [u16]) -> Input<'a> {
    Input {
        descriptor,
        active: 1,
        mode: 1,
        budget: 0,
        aux: 1,
        height: 0,
        counts,
        identity: [0x22; 20],
        context: [0x33; 12],
    }
}

#[test]
fn active_zero_empty_exhausted_and_missing_metadata() {
    let desc = [0u8; 99];
    // Empty counts -> Returned(0x98)
    let mut inp = base_input(&desc, &[]);
    inp.active = 0;
    let obs = classify(&inp, 0x5a).unwrap();
    assert_eq!(obs.frontier, Frontier::Returned);
    assert_eq!(u16::from_le_bytes([obs.output[0], obs.output[1]]), 0x98);
    assert_eq!(&obs.output[2..], &[0x5a; 14]);

    // All-zero counts reaching height 0 -> Returned(0x98)
    let counts = [0u16, 0];
    let mut inp2 = base_input(&desc, &counts);
    inp2.active = 0;
    inp2.height = 1;
    let obs2 = classify(&inp2, 0x5a).unwrap();
    assert_eq!(obs2.frontier, Frontier::Returned);
    assert_eq!(u16::from_le_bytes([obs2.output[0], obs2.output[1]]), 0x98);

    // Height exceeds provided counts -> None (qualification refusal)
    inp2.height = 5;
    assert_eq!(classify(&inp2, 0x5a), None);
}

#[test]
fn encoded_nonzero_identity_and_operation_mode_guards() {
    let mut desc = [0u8; 99];
    // raw = (1<<63) | 2 -> encoded = 3
    desc[..8].copy_from_slice(&(0x8000_0000_0000_0002u64).to_le_bytes());
    desc[0x48] = 1; // odd operation
    desc[0x4e] = 1; // bit 0 set -> Identity frontier
    desc[0x4f..0x63].copy_from_slice(&[0x99; 20]);

    let inp = base_input(&desc, &[]);
    assert_eq!(
        classify(&inp, 0x11),
        Some(Observation {
            output: [0x11; 16],
            frontier: Frontier::Identity {
                encoded: 3,
                mode: 1,
                operation: 1,
                peer: [0x99; 20],
                identity: [0x22; 20],
            },
        })
    );

    // Clear 0x4e bit 0; with mode == 0 and odd operation -> Returned(0x92)
    desc[0x4e] = 0;
    let mut inp2 = base_input(&desc, &[]);
    inp2.mode = 0;
    let obs2 = classify(&inp2, 0x11).unwrap();
    assert_eq!(obs2.frontier, Frontier::Returned);
    assert_eq!(u16::from_le_bytes([obs2.output[0], obs2.output[1]]), 0x92);

    // Even operation with mode == 0 -> Frontier::Operation
    desc[0x48] = 2;
    let inp3 = Input { mode: 0, ..base_input(&desc, &[]) };
    assert_eq!(
        classify(&inp3, 0x11),
        Some(Observation {
            output: [0x11; 16],
            frontier: Frontier::Operation {
                encoded: 3,
                mode: 0,
                context: [0x33; 12],
            },
        })
    );
}

#[test]
fn encoded_zero_mode_zero_returns_0x92() {
    let desc = [0u8; 99];
    let mut inp = base_input(&desc, &[]);
    inp.mode = 0;
    let obs = classify(&inp, 0xee).unwrap();
    assert_eq!(obs.frontier, Frontier::Returned);
    assert_eq!(u16::from_le_bytes([obs.output[0], obs.output[1]]), 0x92);
    assert_eq!(&obs.output[2..], &[0xee; 14]);
}

#[test]
fn encoded_zero_amount_limit_and_budget_guard_chain() {
    let mut desc = [0u8; 99];
    // amount == LIMIT -> Returned(0x154, Some(LIMIT))
    desc[0x58..0x60].copy_from_slice(&LIMIT.to_le_bytes());
    let obs = classify(&base_input(&desc, &[]), 0x44).unwrap();
    assert_eq!(obs.frontier, Frontier::Returned);
    assert_eq!(u16::from_le_bytes([obs.output[0], obs.output[1]]), 0x154);
    assert_eq!(u64::from_le_bytes(obs.output[8..16].try_into().unwrap()), LIMIT);

    // amount == LIMIT - 1 passes limit; descriptor[0x50] != 0 -> Returned(0x10c)
    desc[0x58..0x60].copy_from_slice(&(LIMIT - 1).to_le_bytes());
    desc[0x50] = 1;
    let obs_10c = classify(&base_input(&desc, &[]), 0x44).unwrap();
    assert_eq!(u16::from_le_bytes([obs_10c.output[0], obs_10c.output[1]]), 0x10c);

    // descriptor[0x50] == 0, aux == 0 -> Returned(0x10a)
    desc[0x50] = 0;
    let mut inp_aux0 = base_input(&desc, &[]);
    inp_aux0.aux = 0;
    let obs_10a = classify(&inp_aux0, 0x44).unwrap();
    assert_eq!(u16::from_le_bytes([obs_10a.output[0], obs_10a.output[1]]), 0x10a);

    // aux != 0 -> Frontier::Budget
    let mut inp_ok = base_input(&desc, &[]);
    inp_ok.budget = 777;
    assert_eq!(
        classify(&inp_ok, 0x44),
        Some(Observation {
            output: [0x44; 16],
            frontier: Frontier::Budget {
                encoded: 0,
                mode: 1,
                amount: LIMIT - 1,
                budget: 777,
            },
        })
    );
}

#[test]
fn encoded_zero_zero_amount_and_budget_reaches_operation() {
    let desc = [0u8; 99];
    assert_eq!(
        classify(&base_input(&desc, &[]), 0x77),
        Some(Observation {
            output: [0x77; 16],
            frontier: Frontier::Operation {
                encoded: 0,
                mode: 1,
                context: [0x33; 12],
            },
        })
    );
}
