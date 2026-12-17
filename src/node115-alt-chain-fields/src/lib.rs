#![forbid(unsafe_code)]
//! #115 byte-key selectors. See RE-011-alt-wire-fields for FDE and caller bindings.
//! The caller supplies the MessagePack length separately. A short buffer
//! leaves the output untouched. Only the private matchers are compared.

/// Layout model shared with node115-staking-field-visitors. Nine error
/// discriminants leave 9 for Ok. The matcher never constructs an error.
#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    E0(u8, usize),
    E1(u8),
    E2(u8),
    E3(u8),
    E4(u8),
    E5(u8),
    E6(u8),
    E7(u8),
    E8(u8),
}

macro_rules! record {
    ($module:ident { $($field:ident => $key:literal $(| $alias:literal)?),+ }) => {
        pub mod $module {
            use super::DecodeError;

            #[derive(Debug, Copy, Clone, PartialEq, Eq)]
            pub enum Field { $($field,)+ Ignore }

            #[inline(never)]
            fn select(key: &[u8]) -> Result<Field, DecodeError> {
                match key {
                    $($key $(| $alias)? => Ok(Field::$field),)+
                    _ => Ok(Field::Ignore),
                }
            }

            pub fn read(buffer: &[u8], len: u32, out: &mut Result<Field, DecodeError>) {
                if let Some(key) = buffer.get(..len as usize) {
                    *out = select(key);
                }
            }

            #[test]
            fn keys_and_bounds() {
                let mut out = Err(DecodeError::E1(0));
                read(b"", u32::MAX, &mut out);
                assert_eq!(out, Err(DecodeError::E1(0)));
                read(b"", 0, &mut out);
                assert_eq!(out, Ok(Field::Ignore));
                $(
                    let mut data = $key.to_vec();
                    data.push(0xff);
                    read(&data, data.len() as u32, &mut out);
                    assert_eq!(out, Ok(Field::Ignore));
                    read(&data, $key.len() as u32, &mut out);
                    assert_eq!(out, Ok(Field::$field));
                    data[0] = 0xff;
                    read(&data, $key.len() as u32, &mut out);
                    assert_eq!(out, Ok(Field::Ignore));
                    $(
                        read($alias, $alias.len() as u32, &mut out);
                        assert_eq!(out, Ok(Field::$field));
                    )?
                )+
            }
        }
    };
}

record!(evm_contract {
    Address => b"address", ExtraWeiDecimals => b"evm_extra_wei_decimals"
});
record!(lt_hash {
    Elements => b"n_elements", Bytes => b"n_bytes", Hash => b"hash"
});
record!(lt_hashes {
    Accounts => b"accounts_hash", Contracts => b"contracts_hash", Storage => b"storage_hash"
});
record!(send_to_evm_data {
    Recipient => b"destination_recipient", ChainId => b"destination_chain_id",
    GasLimit => b"gas_limit", Nonce => b"nonce", Data => b"data"
});
record!(l1_to_evm_erc20_transfer {
    Token => b"token", SystemAddress => b"system_address", Contract => b"contract",
    Wei => b"wei", User => b"user", Data => b"send_to_evm_data"
});
record!(tx_legacy_wire {
    ChainId => b"chainId", Nonce => b"nonce", GasPrice => b"gasPrice",
    Gas => b"gas" | b"gasLimit", To => b"to", Value => b"value", Input => b"input"
});
record!(tx_eip2930_wire {
    ChainId => b"chainId", Nonce => b"nonce", GasPrice => b"gasPrice",
    Gas => b"gas" | b"gasLimit", To => b"to", Value => b"value",
    AccessList => b"accessList", Input => b"input"
});
record!(block_body_wire {
    Transactions => b"transactions", Ommers => b"ommers", Withdrawals => b"withdrawals"
});
record!(transaction_signed_wire {
    Signature => b"signature", Transaction => b"transaction"
});
record!(signed_authorization_wire {
    ChainId => b"chainId", Address => b"address", Nonce => b"nonce",
    YParity => b"yParity", R => b"r", S => b"s"
});
record!(build_block_context {
    Mempool => b"mempool", BucketGuard => b"bucket_guard", LatestBlock => b"latest_block"
});
record!(validator_l1_vote_tracker {
    PruneBucketGuard => b"prune_bucket_guard", At2 => b"at2", Active => b"active", Hc => b"hc"
});
