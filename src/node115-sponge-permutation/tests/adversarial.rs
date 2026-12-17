//! Target-grounded and adversarial algebraic/diffusion tests for node #115
//! 25-lane Keccak-f[1600] permutation (`0x5cda380..0x5cda902`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_sponge_permutation::permute;

#[test]
fn zero_state_matches_nist_fips202_keccak_f1600_and_second_application_differs() {
    let mut state = [0u64; 25];
    permute(&mut state);
    // Known FIPS-202 Keccak-f[1600](0^1600) first and last lanes.
    assert_eq!(state[0], 0xf125_8f79_40e1_dde7);
    assert_eq!(state[1], 0x84d5_ccf9_33c0_478a);
    assert_eq!(state[24], 0xeaf1_ff7b_5cec_a249);

    let after_one = state;
    permute(&mut state);
    assert_ne!(state, after_one);
    assert_ne!(state, [0u64; 25]);
}

#[test]
fn single_bit_flip_in_every_lane_diffuses_across_state() {
    let mut base = [0u64; 25];
    permute(&mut base);
    for lane in 0..25 {
        for bit in [0u32, 31, 63] {
            let mut perturbed = [0u64; 25];
            perturbed[lane] = 1u64 << bit;
            permute(&mut perturbed);
            let diff_lanes = base.iter().zip(perturbed.iter()).filter(|(a, b)| a != b).count();
            assert_eq!(diff_lanes, 25, "lane {lane} bit {bit} must diffuse to all 25 lanes");
        }
    }
}

#[test]
fn determinism_and_all_ones_boundary() {
    let mut a = [u64::MAX; 25];
    let mut b = [u64::MAX; 25];
    permute(&mut a);
    permute(&mut b);
    assert_eq!(a, b);
    assert_ne!(a, [u64::MAX; 25]);
}
