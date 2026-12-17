use node115_sponge_permutation::permute;

fn lanes(line: &str) -> [u64; 25] {
    assert_eq!(line.len(), 400);
    std::array::from_fn(|i| {
        u64::from_str_radix(&line[i * 16..i * 16 + 16], 16)
            .unwrap()
            .swap_bytes()
    })
}

// All 200 bytes of every pre-Rust row from the 0x5cda380 permutation.
#[test]
fn full_state_matches_frozen_node115_vectors() {
    let inputs =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/inputs.txt");
    let expected =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/expected.txt");
    assert_eq!(
        (inputs.lines().count(), expected.lines().count()),
        (262, 262)
    );
    for (i, (input, output)) in inputs.lines().zip(expected.lines()).enumerate() {
        let mut state = lanes(input);
        permute(&mut state);
        assert_eq!(state, lanes(output), "fixture {i}");
    }
}
