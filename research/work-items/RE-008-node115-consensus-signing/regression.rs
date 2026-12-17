// The same logical timeout on both sides. Only the old API required a
// redundant stake_lookup_round. Capture the input to digest_payload verbatim.
use node115_consensus::nested_certificate::{
    history::{Rounds, StakeHistory},
    sigmap::SigMap,
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use node115_consensus::*;

struct Inspect;
impl SignaturePrimitives for Inspect {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        unreachable!()
    }
    fn recover(&self, _: &[u8; 65], _: &[u8; 32]) -> Option<Address> {
        None
    }
}
impl AdmissionPrimitives for Inspect {
    fn digest_payload(&self, variant: u64, payload: &[u8]) -> [u8; 32] {
        print!("{variant:02x}");
        for byte in payload {
            print!("{byte:02x}");
        }
        println!();
        [0; 32]
    }
}
fn main() {
    let signer = [0x11; 20];
    let ctx = Context {
        pair: [7, 250],
        quorum_fraction_bits: 0,
    };
    let provider = StakeHistory::new(
        Rounds::tree([(
            250,
            StakeSet {
                stakes: StakeMap::tree([(signer, 1)]),
                validators: [signer].into(),
                validator_count: 1,
            },
        )]),
        250,
        250,
        0,
    );
    let input = SignedTimeoutInput {
        #[cfg(base)]
        stake_lookup_round: 250,
        hardfork_pair: ctx.pair,
        timeout_round: 65536,
        signer,
        signature: [0; 65],
        high_qc: Certificate {
            sigs: SigMap::empty_ring(),
            pair: ctx.pair,
            f30: 250,
            f38: 250,
            f40: 250,
            hash: [0; 32],
        },
    };
    let tc = VerifiableTimeoutCertificate {
        high_qc: input.high_qc.clone(),
        round: input.timeout_round,
        signatures: vec![TcSignatureEntry {
            signer,
            high_qc_round: input.high_qc.f30,
            signature: input.signature,
        }],
    };
    assert_eq!(
        admit_signed_timeout(input, &ctx, &provider, &Inspect),
        Err(TimeoutAdmissionError::InvalidSigner)
    );
    let error = verify_timeout_certificate(&tc, &ctx, &provider, &Inspect).unwrap_err();
    println!("tc_error={:#04x}", error.tag().unwrap());
}
