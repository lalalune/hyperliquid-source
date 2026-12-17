//! Bounded caller for the VoteGlobalAction payload and unit-variant error paths.
use alt_action_readers::MessagePack;
use node115_alt_trading_action_deserialize::vote_global::VoteGlobalAction;
use serde::Deserialize;

#[derive(Deserialize)]
#[allow(dead_code)]
enum VotePayloadProbe {
    VoteGlobalAction(VoteGlobalAction),
}

fn main() {
    std::hint::black_box(VotePayloadProbe::deserialize::<&'static mut MessagePack> as fn(_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::from_slice;

    #[test]
    fn payload_required() {
        for (wire, expected) in [(b'A', "tuple"), (b'I', "struct"), (b'b', "newtype")] {
            let message = from_slice::<VoteGlobalAction>(&[0xa1, wire]).err().unwrap().to_string();
            assert_eq!(message, format!("invalid type: unit variant, expected {expected} variant"));
        }
        let prefix = b"\xb0VoteGlobalAction";
        let message = from_slice::<VotePayloadProbe>(prefix).err().unwrap().to_string();
        assert_eq!(message, "invalid type: unit variant, expected newtype variant");
        for n in 0..prefix.len() {
            assert!(from_slice::<VotePayloadProbe>(&prefix[..n]).is_err());
        }
    }

    #[test]
    fn valid_unit_and_value() {
        assert!(matches!(from_slice::<VoteGlobalAction>(b"\xa1t"), Ok(VoteGlobalAction::T_)));
        assert!(matches!(from_slice::<VoteGlobalAction>(b"\x81\xa1b\x00"), Ok(VoteGlobalAction::B_(0))));
        assert!(matches!(from_slice::<VotePayloadProbe>(b"\x81\xb0VoteGlobalAction\xa1t"),
                         Ok(VotePayloadProbe::VoteGlobalAction(VoteGlobalAction::T_))));
    }
}
