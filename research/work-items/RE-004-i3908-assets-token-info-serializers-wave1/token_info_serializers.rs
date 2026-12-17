#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room Node #115 `assets` (`#3908`) `SpotMeta::TokenInfo` and
//! `GasAuction` outlined `rmp_serde` field serializer reconstructions.
//!
//! Zero external dependencies; compiled with `rustc +1.95.0 --edition=2021 -O
//! -C overflow-checks=yes -C relocation-model=pie -C codegen-units=16`.
//!
//! Covers 7 field-serializer families across 19 previously uncompared #115 FDEs
//! (5,053 B total, 0 non-relocation diffs):
//! - `TokenInfo::non_circulating_users` (3 CGUs x 207 B = 621 B)
//! - `TokenInfo::deployer_trading_fee_share` (3 CGUs x 252 B = 756 B)
//! - `TokenInfo::deploy_gas_token` (3 CGUs x 240 B = 720 B)
//! - `TokenInfo::annotation` (3 CGUs x 297 B = 891 B)
//! - `TokenInfo::evm_contract` (3 CGUs x 295 B = 885 B)
//! - `TokenInfo::frozen_users` (3 CGUs x 312 B = 936 B)
//! - `GasAuction::min_gas` (1 CGU x 244 B = 244 B)

use std::hint::black_box;

#[repr(C)]
struct Encoder {
    out: Vec<u8>,
    config: [u8; 3],
    named: u8,
}

#[repr(u64)]
enum WriteErr {
    Marker(std::io::Error),
    Data(std::io::Error),
}

enum EncodeErr {
    Write(WriteErr),
    Invalid,
    Depth,
    Other,
    Message(String),
}

struct SeqVal([u64; 3]);
struct PlainVal([u64; 3]);
struct EvmContract([u8; 21]);

#[inline(never)]
fn ser_seq_efirst(result: &mut Result<(), EncodeErr>, e: &mut Encoder, val: &SeqVal) {
    black_box((e, val));
    *result = Ok(());
}

#[inline(never)]
fn ser_str_vfirst(val: &String, e: &mut Encoder) -> Result<(), EncodeErr> {
    black_box((val, e));
    Ok(())
}

#[inline(never)]
fn ser_evm_vfirst(val: &EvmContract, e: &mut Encoder) -> Result<(), EncodeErr> {
    black_box((val, e));
    Ok(())
}

#[inline(never)]
fn ser_plain_efirst(e: &mut Encoder, val: &PlainVal) -> Result<(), EncodeErr> {
    black_box((e, val));
    Ok(())
}

#[inline(never)]
fn write_u64_stub(e: &mut Encoder, n: u64) -> Result<u64, WriteErr> {
    black_box((e, n));
    black_box(Ok(n))
}

#[inline(never)]
fn token_info_non_circulating_users(
    result: &mut Result<(), EncodeErr>,
    e: &mut Encoder,
    val: &SeqVal,
) {
    if e.named == 1 {
        e.out.extend_from_slice(&[0xb5]);
        e.out.extend_from_slice(b"non_circulating_users");
    }
    ser_seq_efirst(result, e, val)
}

#[inline(never)]
fn token_info_deployer_trading_fee_share(e: &mut Encoder, n: u64) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xba]);
        e.out.extend_from_slice(b"deployer_trading_fee_share");
    }
    write_u64_stub(e, n).map_err(EncodeErr::Write)?;
    Ok(())
}

#[inline(never)]
fn token_info_deploy_gas_token(e: &mut Encoder, n: u64) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xb0]);
        e.out.extend_from_slice(b"deploy_gas_token");
    }
    write_u64_stub(e, n).map_err(EncodeErr::Write)?;
    Ok(())
}

#[inline(never)]
fn gas_auction_min_gas(e: &mut Encoder, n: u64) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xa7]);
        e.out.extend_from_slice(b"min_gas");
    }
    write_u64_stub(e, n).map_err(EncodeErr::Write)?;
    Ok(())
}

#[inline(never)]
fn token_info_annotation(e: &mut Encoder, val: &Option<String>) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xaa]);
        e.out.extend_from_slice(b"annotation");
    }
    match val {
        Some(v) => ser_str_vfirst(v, e),
        None => {
            e.out.extend_from_slice(&[0xc0]);
            Ok(())
        }
    }
}

#[inline(never)]
fn token_info_evm_contract(e: &mut Encoder, val: &Option<EvmContract>) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xac]);
        e.out.extend_from_slice(b"evm_contract");
    }
    match val {
        Some(v) => ser_evm_vfirst(v, e),
        None => {
            e.out.extend_from_slice(&[0xc0]);
            Ok(())
        }
    }
}

#[inline(never)]
fn token_info_frozen_users(e: &mut Encoder, val: &Option<PlainVal>) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xac]);
        e.out.extend_from_slice(b"frozen_users");
    }
    match val {
        Some(v) => ser_plain_efirst(e, v),
        None => {
            e.out.extend_from_slice(&[0xc0]);
            Ok(())
        }
    }
}

fn main() {
    black_box(token_info_non_circulating_users as *const ());
    let mut e = Encoder {
        out: Vec::new(),
        config: [0; 3],
        named: black_box(1),
    };
    let _ = black_box(token_info_deployer_trading_fee_share(
        black_box(&mut e),
        black_box(2),
    ));
    let _ = black_box(token_info_deploy_gas_token(black_box(&mut e), black_box(2)));
    let _ = black_box(gas_auction_min_gas(black_box(&mut e), black_box(2)));
    let s: Option<String> = black_box(None);
    let _ = black_box(token_info_annotation(black_box(&mut e), black_box(&s)));
    let evm: Option<EvmContract> = black_box(None);
    let _ = black_box(token_info_evm_contract(black_box(&mut e), black_box(&evm)));
    let pv: Option<PlainVal> = black_box(None);
    let _ = black_box(token_info_frozen_users(black_box(&mut e), black_box(&pv)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_enc(named: u8) -> Encoder {
        Encoder {
            out: Vec::new(),
            config: [0; 3],
            named,
        }
    }

    #[test]
    fn non_circulating_users_named_mode_boundaries() {
        let seq = SeqVal([0, 0, 0]);
        for named in [0u8, 1, 2] {
            let mut e = mk_enc(named);
            let mut status = Err(EncodeErr::Depth);
            token_info_non_circulating_users(&mut status, &mut e, &seq);
            assert!(status.is_ok());
            if named == 1 {
                assert_eq!(e.out, b"\xb5non_circulating_users");
            } else {
                assert!(e.out.is_empty());
            }
        }
    }

    #[test]
    fn scalar_field_writers_emit_exact_msgpack_fixstr_keys() {
        for named in [0u8, 1, 2] {
            let mut e = mk_enc(named);
            assert!(token_info_deployer_trading_fee_share(&mut e, 42).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xbadeployer_trading_fee_share"[..]
                } else {
                    &b""[..]
                }
            );

            e.out.clear();
            assert!(token_info_deploy_gas_token(&mut e, 7).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xb0deploy_gas_token"[..]
                } else {
                    &b""[..]
                }
            );

            e.out.clear();
            assert!(gas_auction_min_gas(&mut e, 1000).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xa7min_gas"[..]
                } else {
                    &b""[..]
                }
            );
        }
    }

    #[test]
    fn option_field_writers_emit_nil_0xc0_on_none_and_delegate_on_some() {
        for named in [0u8, 1, 2] {
            let mut e = mk_enc(named);
            assert!(token_info_annotation(&mut e, &None).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xaaannotation\xc0"[..]
                } else {
                    &b"\xc0"[..]
                }
            );
            e.out.clear();
            assert!(token_info_annotation(&mut e, &Some("v".to_string())).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xaaannotation"[..]
                } else {
                    &b""[..]
                }
            );

            e.out.clear();
            assert!(token_info_evm_contract(&mut e, &None).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xacevm_contract\xc0"[..]
                } else {
                    &b"\xc0"[..]
                }
            );
            e.out.clear();
            assert!(token_info_evm_contract(&mut e, &Some(EvmContract([0u8; 21]))).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xacevm_contract"[..]
                } else {
                    &b""[..]
                }
            );

            e.out.clear();
            assert!(token_info_frozen_users(&mut e, &None).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xacfrozen_users\xc0"[..]
                } else {
                    &b"\xc0"[..]
                }
            );
            e.out.clear();
            assert!(token_info_frozen_users(&mut e, &Some(PlainVal([1, 2, 3]))).is_ok());
            assert_eq!(
                e.out,
                if named != 0 {
                    &b"\xacfrozen_users"[..]
                } else {
                    &b""[..]
                }
            );
        }
    }
}
