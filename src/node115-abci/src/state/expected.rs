//! Expected-type diagnostics from the #115 state and vote deserializers.
//! These marker types describe the input expected by a visitor. They do
//! not specify the fields or the wire representation of that input.
use std::fmt;

macro_rules! expected_types {
    ($($name:ident => $text:literal),+ $(,)?) => {
        $(
            pub struct $name;

            impl fmt::Display for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str($text)
                }
            }
        )+
    };
}

expected_types! {
    AbciDigest => "tuple struct AbciDigest",
    AbciStateDe => "struct AbciStateDe",
    ColdHardQuorumPolicy => "unit struct ColdHardQuorumPolicy",
    ColdQuorumL1Hash => "struct ColdQuorumL1Hash",
    HardforkHashTracker => "struct HardforkHashTracker",
    HashHardQuorum => "struct HashHardQuorum",
    HashSignatureTracker => "struct HashSignatureTracker",
    L1TxHash => "tuple struct L1TxHash",
    LtHash => "struct LtHash",
    LtHashes => "struct LtHashes",
    NoopHardQuorumPolicy => "unit struct NoopHardQuorumPolicy",
    QuorumStatus => "enum QuorumStatus",
    VoteAbciDigestAction => "struct VoteAbciDigestAction",
    VoteL1HashAction => "struct VoteL1HashAction",
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn distinguishes_nested_hash_names() {
        assert_eq!(
            format!("{LtHashes} / {LtHash}"),
            "struct LtHashes / struct LtHash"
        );
        assert_eq!(AbciDigest.to_string(), "tuple struct AbciDigest");
    }

    #[test]
    fn propagates_writer_failure() {
        struct Reject;
        impl Write for Reject {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                assert_eq!(text, "enum QuorumStatus");
                Err(fmt::Error)
            }
        }
        assert!(write!(Reject, "{QuorumStatus}").is_err());
    }
}
