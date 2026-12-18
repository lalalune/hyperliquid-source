// MIT. Partial native views, not serialization layouts.
#[repr(C)]
pub struct Attestation {
    round: u64,
    opaque: [u64; 9],
}
#[repr(C)]
pub struct Certificate {
    prefix: [u64; 4],
    hardfork: (u64, u64),
    high_qc_round: u64,
    opaque: [u64; 6],
    attestations: L1Map<Address, Attestation>,
    round: u64,
}
#[repr(C)]
pub struct Summary {
    validator_to_attested_round: L1Map<Address, u64>,
    round: u64,
    high_qc_round: u64,
    hardfork: (u64, u64),
}

const _: () = {
    assert!(size_of::<(Address, Attestation)>() == 104);
    assert!(size_of::<(Address, u64)>() == 32);
    assert!(std::mem::offset_of!(Certificate, attestations) == 104);
    assert!(std::mem::offset_of!(Certificate, round) == 136);
    assert!(size_of::<Summary>() == 64);
};

#[inline(never)]
pub fn project(c: &Certificate) -> Summary {
    Summary {
        round: c.round,
        high_qc_round: c.high_qc_round,
        hardfork: c.hardfork,
        validator_to_attested_round: build(
            c.attestations
                .iter()
                .map(|(key, value)| (*key, value.round))
                .collect(),
        ),
    }
}
