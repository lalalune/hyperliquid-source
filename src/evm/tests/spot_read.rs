use evm::precompiles::*;
use std::collections::{BTreeMap, BTreeSet};

fn run(
    asset: u32,
    state: &SpotReadState<'_>,
    gas: u64,
    read: impl FnOnce(usize) -> u64,
) -> ReadPrecompileOutput {
    let mut data = [0; 32];
    data[28..].copy_from_slice(&asset.to_be_bytes());
    dispatch_read_precompile(
        &read_precompile_address(0x808),
        &BTreeSet::new(),
        &data,
        gas,
        0,
        |key, input, limit| {
            assert_eq!(key, 0x808);
            execute_spot_read_precompile(input, limit, state, read)
        },
    )
    .unwrap()
}

#[test]
fn encoded_read_rechecks_identity() {
    let mut state = SpotReadState {
        spot_tokens: &[1, 0],
        token_spots: &[vec![1], vec![0]],
        pairs: &BTreeMap::from([(3, [0, 1]), (4, [0, 1])]),
        token_pairs: &BTreeMap::from([(0, 3), (1, 3)]),
    };
    let read = |i| [42, 100][i];
    for (id, spot) in [(100000030, 1), (100000031, 0)] {
        assert_eq!(run(id, &state, 3112, read), run(spot, &state, 3112, read));
    }
    let invalid = ReadPrecompileOutput::Error("Invalid spot".into());
    assert_eq!(run(100000040, &state, 2056, |_| panic!()), invalid);
    let ambiguous = [vec![0, 1], vec![]];
    state.token_spots = &ambiguous;
    for id in [100000030, 100000031] {
        assert_eq!(run(id, &state, 3112, |_| panic!()), invalid);
    }
}

#[test]
fn admission_precedes_decode_and_book_precedes_final_charge() {
    let state = SpotReadState {
        spot_tokens: &[0],
        token_spots: &[],
        pairs: &BTreeMap::new(),
        token_pairs: &BTreeMap::new(),
    };
    let mut dirty = [0; 32];
    dirty[0] = 1;
    for gas in [2055, 2056] {
        let expected = if gas == 2055 {
            ReadPrecompileOutput::OutOfGas
        } else {
            ReadPrecompileOutput::Error("Invalid input".into())
        };
        assert_eq!(
            execute_spot_read_precompile(&dirty, gas, &state, |_| panic!()),
            expected
        );
    }
    let mut called = false;
    assert_eq!(
        run(0, &state, 3111, |_| {
            called = true;
            0
        }),
        ReadPrecompileOutput::OutOfGas
    );
    assert!(called);
}
