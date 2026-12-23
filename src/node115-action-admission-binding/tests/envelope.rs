#[path = "../envelope.rs"]
mod envelope;
use envelope::{EnvelopeRoute::*, envelope_route};
use node115_action_admission_binding::OutsideRecoveredDomain;

#[test]
fn nesting_precedes_identity_and_identity_precedes_classification() {
    let signer = [0x35; 20];
    let route = |outer, inner, address: &[u8; 20]| envelope_route(outer, inner, &signer, address);
    for pos in 0..20 {
        let mut other = signer;
        other[pos] ^= 0x80;
        assert_eq!(route(0xbb, 0xba, &other), Ok(OtherAction));
        assert_eq!(route(0xba, 0xba, &other), Ok(RejectInnerAction));
        assert_eq!(route(0xba, 0x85, &other), Ok(SignerMismatch));
        assert_eq!(route(0xba, 0x86, &other), Ok(SignerMismatch));
        assert_eq!(route(0xba, u64::MAX, &other), Ok(SignerMismatch));
    }
    assert_eq!(route(0xba, 0x85, &signer), Ok(RejectInnerAction));
    assert_eq!(route(0xba, 0x86, &signer), Ok(LookupAccount));
    assert_eq!(route(0xba, 0x1_0000_00ba, &signer), Ok(RejectInnerAction));
    assert_eq!(
        route(0xba, 0x1_0000_0086, &signer),
        Err(OutsideRecoveredDomain)
    );
}
