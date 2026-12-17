pub mod node_types {
    pub mod round {
        use bincode_fork::*;
        pub struct Round(pub u64);
        impl Decode for Round {
            fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
                Ok(Round(Decode::decode(d)?))
            }
        }
    }
}
