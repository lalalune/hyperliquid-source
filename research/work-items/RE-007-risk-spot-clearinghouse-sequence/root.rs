pub fn read(wire: &[u8]) -> Result<spot_evm::SpotClearinghouse, rmp_serde::decode::Error> {
    rmp_serde::from_slice(wire)
}
#[cfg(test)]
mod tests {
    use super::*;
    use spot_evm::SpotClearinghouse as S;
    use std::mem::{offset_of, size_of};
    #[test]
    fn spot_layout() {
        assert_eq!(size_of::<S>(), 0x5f0);
        assert_eq!(
            [
                offset_of!(S, meta),
                offset_of!(S, user_states),
                offset_of!(S, daily_exchange_scaled_and_raw_vlms),
                offset_of!(S, token_to_genesis),
                offset_of!(S, token_to_max_supply),
                offset_of!(S, token_fees_collected),
                offset_of!(S, native_token),
                offset_of!(S, spot_dusting_opted_out_users),
                offset_of!(S, evm_transfer_escrows),
                offset_of!(S, eec),
                offset_of!(S, eebl),
                offset_of!(S, token_to_pending_evm_contract),
                offset_of!(S, pmr),
                offset_of!(S, soh)
            ],
            [
                0x10, 0x370, 0x4d0, 0x4f0, 0x510, 0x530, 0, 0x5c8, 0x550, 0x5b0, 0x5e0, 0x570,
                0x590, 0x3b8
            ]
        );
    }
    #[test]
    fn empty_and_short() {
        for wire in [&[0xc4, 0][..], &[0xc5, 0, 0], &[0xc6, 0, 0, 0, 0]] {
            assert_eq!(
                read(wire).err().unwrap().to_string(),
                "invalid length 0, expected struct SpotClearinghouse with 14 elements"
            );
        }
        assert!(matches!(
            read(&[0xc4, 2, 0]),
            Err(rmp_serde::decode::Error::InvalidDataRead(_))
        ));
    }
    #[test]
    fn rejected_meta() {
        for n in 0..=255 {
            for wire in [&[0xc4, 1, n][..], &[0xc4, 2, n, 0]] {
                assert_eq!(
                    read(wire).err().unwrap().to_string(),
                    format!("invalid type: integer `{n}`, expected struct SpotMeta")
                );
            }
        }
    }
}
