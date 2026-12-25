//! EVM transaction MessagePack serde field-identifier visitors for Node #115:
//!   - TxLegacyWire::__FieldVisitor::visit_str      (0x4440c80, 0x5ae1eb0; 250 B each)
//!   - TxEip2930Wire::__FieldVisitor::visit_str     (0x4441c40, 0x5ae2550; 292 B each)
//!   - TxEip1559Wire::__FieldVisitor::visit_bytes   (0x4441640, 0x5ae20c0; 798 B each)
//!   - TxEip4844Wire::__FieldVisitor::visit_bytes   (0x4441ea0, 0x5ae2680; 1,160 B each)
//!   - TxEip7702Wire::__FieldVisitor::visit_bytes   (0x44426d0, 0x5ae2ce0; 974 B each)
#![forbid(unsafe_code)]

use std::hint::black_box as b;

/// Layout-equivalent model of `rmp_serde::decode::Error` (9 error variants with 1-byte tag
/// and >16-byte payload so `Result<Field, RmpErr>` returns via sret with Ok tag 9 at +0 and
/// field discriminant at +1).
#[allow(dead_code)]
pub enum RmpErr {
    E0(u8),
    E1(u8),
    E2(u8),
    E3(u8),
    E4(u8),
    E5(u8),
    E6(u8),
    E7(u8),
    E8(u8, [u64; 3]),
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyField {
    ChainId,
    Nonce,
    GasPrice,
    Gas,
    To,
    Value,
    Input,
    Ignore,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip2930Field {
    ChainId,
    Nonce,
    GasPrice,
    Gas,
    To,
    Value,
    AccessList,
    Input,
    Ignore,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip1559Field {
    ChainId,
    Nonce,
    Gas,
    MaxFeePerGas,
    MaxPriorityFeePerGas,
    To,
    Value,
    AccessList,
    Input,
    Ignore,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip4844Field {
    ChainId,
    Nonce,
    Gas,
    MaxFeePerGas,
    MaxPriorityFeePerGas,
    To,
    Value,
    AccessList,
    BlobVersionedHashes,
    MaxFeePerBlobGas,
    Input,
    Ignore,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eip7702Field {
    ChainId,
    Nonce,
    Gas,
    MaxFeePerGas,
    MaxPriorityFeePerGas,
    To,
    Value,
    AccessList,
    AuthorizationList,
    Input,
    Ignore,
}

#[inline(never)]
pub fn legacy_visit_str(v: &str) -> Result<LegacyField, RmpErr> {
    match v {
        "chainId" => Ok(LegacyField::ChainId),
        "nonce" => Ok(LegacyField::Nonce),
        "gasPrice" => Ok(LegacyField::GasPrice),
        "gas" | "gasLimit" => Ok(LegacyField::Gas),
        "to" => Ok(LegacyField::To),
        "value" => Ok(LegacyField::Value),
        "input" => Ok(LegacyField::Input),
        _ => Ok(LegacyField::Ignore),
    }
}

#[inline(never)]
pub fn eip2930_visit_str(v: &str) -> Result<Eip2930Field, RmpErr> {
    match v {
        "chainId" => Ok(Eip2930Field::ChainId),
        "nonce" => Ok(Eip2930Field::Nonce),
        "gasPrice" => Ok(Eip2930Field::GasPrice),
        "gas" | "gasLimit" => Ok(Eip2930Field::Gas),
        "to" => Ok(Eip2930Field::To),
        "value" => Ok(Eip2930Field::Value),
        "accessList" => Ok(Eip2930Field::AccessList),
        "input" => Ok(Eip2930Field::Input),
        _ => Ok(Eip2930Field::Ignore),
    }
}

#[inline(never)]
pub fn eip1559_visit_bytes(v: &[u8]) -> Result<Eip1559Field, RmpErr> {
    match v {
        b"chainId" => Ok(Eip1559Field::ChainId),
        b"nonce" => Ok(Eip1559Field::Nonce),
        b"gas" | b"gasLimit" => Ok(Eip1559Field::Gas),
        b"maxFeePerGas" => Ok(Eip1559Field::MaxFeePerGas),
        b"maxPriorityFeePerGas" => Ok(Eip1559Field::MaxPriorityFeePerGas),
        b"to" => Ok(Eip1559Field::To),
        b"value" => Ok(Eip1559Field::Value),
        b"accessList" => Ok(Eip1559Field::AccessList),
        b"input" => Ok(Eip1559Field::Input),
        _ => Ok(Eip1559Field::Ignore),
    }
}

#[inline(never)]
pub fn eip4844_visit_bytes(v: &[u8]) -> Result<Eip4844Field, RmpErr> {
    match v {
        b"chainId" => Ok(Eip4844Field::ChainId),
        b"nonce" => Ok(Eip4844Field::Nonce),
        b"gas" | b"gasLimit" => Ok(Eip4844Field::Gas),
        b"maxFeePerGas" => Ok(Eip4844Field::MaxFeePerGas),
        b"maxPriorityFeePerGas" => Ok(Eip4844Field::MaxPriorityFeePerGas),
        b"to" => Ok(Eip4844Field::To),
        b"value" => Ok(Eip4844Field::Value),
        b"accessList" => Ok(Eip4844Field::AccessList),
        b"blobVersionedHashes" => Ok(Eip4844Field::BlobVersionedHashes),
        b"maxFeePerBlobGas" => Ok(Eip4844Field::MaxFeePerBlobGas),
        b"input" => Ok(Eip4844Field::Input),
        _ => Ok(Eip4844Field::Ignore),
    }
}

#[inline(never)]
pub fn eip7702_visit_bytes(v: &[u8]) -> Result<Eip7702Field, RmpErr> {
    match v {
        b"chainId" => Ok(Eip7702Field::ChainId),
        b"nonce" => Ok(Eip7702Field::Nonce),
        b"gas" | b"gasLimit" => Ok(Eip7702Field::Gas),
        b"maxFeePerGas" => Ok(Eip7702Field::MaxFeePerGas),
        b"maxPriorityFeePerGas" => Ok(Eip7702Field::MaxPriorityFeePerGas),
        b"to" => Ok(Eip7702Field::To),
        b"value" => Ok(Eip7702Field::Value),
        b"accessList" => Ok(Eip7702Field::AccessList),
        b"authorizationList" => Ok(Eip7702Field::AuthorizationList),
        b"input" => Ok(Eip7702Field::Input),
        _ => Ok(Eip7702Field::Ignore),
    }
}

#[cfg(feature = "run")]
fn run_behavioral() {
    let str_cases: &[&str] = &[
        "", "t", "to", "To", "tO", "tx",
        "gas", "Gas", "gaS", "gas!",
        "nonce", "Nonce", "noncE", "value", "valuE", "input", "inpuT", "other",
        "chainId", "chainid", "chainID", "chainI_",
        "gasPrice", "gasprice", "gasLimit", "gaslimit", "gasLimiT",
        "accessList", "accesslist", "accessLisT",
        "maxFeePerGas", "maxFeePerGaS",
        "maxFeePerBlobGas", "maxFeePerBlobGaS",
        "authorizationList", "authorizationLisT",
        "blobVersionedHashes", "blobVersionedHasheS",
        "maxPriorityFeePerGas", "maxPriorityFeePerGaS",
        "aaaaaaaaaaaaaaaaaaaaaaa",
    ];
    for &s in str_cases {
        let f0 = legacy_visit_str(s).ok().unwrap() as u8;
        let f1 = eip2930_visit_str(s).ok().unwrap() as u8;
        let f2 = eip1559_visit_bytes(s.as_bytes()).ok().unwrap() as u8;
        let f3 = eip4844_visit_bytes(s.as_bytes()).ok().unwrap() as u8;
        let f4 = eip7702_visit_bytes(s.as_bytes()).ok().unwrap() as u8;
        println!("str {s}: {f0} {f1} {f2} {f3} {f4}");
    }
    let raw_cases: &[&[u8]] = &[
        b"\xff\xfe",
        b"to\x00",
        b"gas\xff",
        b"chainId\x80",
        b"\x80\x81\x82\x83\x84",
        b"blobVersionedHashes\xff",
    ];
    for (idx, raw) in raw_cases.iter().enumerate() {
        let f2 = eip1559_visit_bytes(raw).ok().unwrap() as u8;
        let f3 = eip4844_visit_bytes(raw).ok().unwrap() as u8;
        let f4 = eip7702_visit_bytes(raw).ok().unwrap() as u8;
        println!("raw {idx}: {f2} {f3} {f4}");
    }
}

fn main() {
    b(legacy_visit_str as fn(&str) -> Result<LegacyField, RmpErr>);
    b(eip2930_visit_str as fn(&str) -> Result<Eip2930Field, RmpErr>);
    b(eip1559_visit_bytes as fn(&[u8]) -> Result<Eip1559Field, RmpErr>);
    b(eip4844_visit_bytes as fn(&[u8]) -> Result<Eip4844Field, RmpErr>);
    b(eip7702_visit_bytes as fn(&[u8]) -> Result<Eip7702Field, RmpErr>);
    #[cfg(feature = "run")]
    run_behavioral();
}
