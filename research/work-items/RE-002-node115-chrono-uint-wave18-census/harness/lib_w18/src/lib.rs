#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use alloy_primitives::{Address, Bytes, FixedBytes, B256, U256 as AlloyU256};
use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles, TrieMask};
use chrono::{DateTime, Days, FixedOffset, Local, Months, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, TimeZone, Utc};
use clap::{App, Arg, SubCommand};
use keccak_asm::{Digest, Keccak256, Keccak512, Sha3_256};
use primitive_types::{H128, H160, H256, H512, U128, U256, U512};
use ruint::Uint;
use std::str::FromStr;

#[inline(never)]
fn ex_chrono_full(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("2026-01-01T00:00:00Z");
    let now = Utc::now();
    let loc = Local::now();
    let d = now.date_naive();
    let dt = now.naive_utc();
    let td = TimeDelta::seconds(buf.len() as i64);

    if core::hint::black_box(false) {
        let _ = core::hint::black_box(d - td);
        let _ = core::hint::black_box(d + td);
        let _ = core::hint::black_box(dt - td);
        let _ = core::hint::black_box(dt + td);
        let _ = core::hint::black_box(d.checked_add_days(Days::new(7)));
        let _ = core::hint::black_box(d.checked_sub_days(Days::new(7)));
        let _ = core::hint::black_box(d.checked_add_months(Months::new(1)));
        let _ = core::hint::black_box(d.checked_sub_months(Months::new(1)));
        let _ = core::hint::black_box(loc.naive_local());
        let _ = core::hint::black_box(now.with_timezone(&FixedOffset::east_opt(3600).unwrap()));
        let _ = core::hint::black_box(now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let _ = core::hint::black_box(now.to_rfc2822());
        let _ = core::hint::black_box(now.format("%Y-%m-%d %H:%M:%S%.6f %z").to_string());
        let _ = core::hint::black_box(loc.format("%Y%m%d-%H%M%S").to_string());
        let _ = core::hint::black_box(d.format("%Y-%m-%d").to_string());
        let _ = core::hint::black_box(DateTime::parse_from_rfc3339(s));
        let _ = core::hint::black_box(DateTime::parse_from_rfc2822(s));
        let _ = core::hint::black_box(DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S %z"));
        let _ = core::hint::black_box(NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S"));
        let _ = core::hint::black_box(NaiveDate::parse_from_str(s, "%Y-%m-%d"));
        let _ = core::hint::black_box(NaiveTime::parse_from_str(s, "%H:%M:%S"));
        let _ = core::hint::black_box(Utc.timestamp_opt(buf.len() as i64, 0));
        let _ = core::hint::black_box(Utc.timestamp_millis_opt(buf.len() as i64));
        let _ = core::hint::black_box(Local.from_local_datetime(&dt));
        let _ = core::hint::black_box(serde_json::from_str::<DateTime<Utc>>(s));
        let _ = core::hint::black_box(serde_json::from_str::<NaiveDate>(s));
        let _ = core::hint::black_box(serde_json::from_str::<NaiveDateTime>(s));
        let _ = core::hint::black_box(serde_json::to_string(&(now, d, dt)));
        let _ = core::hint::black_box(rmp_serde::from_slice::<DateTime<Utc>>(buf));
        let _ = core::hint::black_box(rmp_serde::to_vec(&(now, d, dt)));
    }
}

#[inline(never)]
fn ex_uints(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("123456789");
    let u128v = U128::from_dec_str(s).unwrap_or_else(|_| U128::from(buf.len() as u64));
    let u256v = U256::from_dec_str(s).unwrap_or_else(|_| U256::from(buf.len() as u64));
    let u512v = U512::from_dec_str(s).unwrap_or_else(|_| U512::from(buf.len() as u64));
    let _ = core::hint::black_box((
        U256::from_str_radix(s, 16),
        U256::from_str_radix(s, 10),
        U512::from_str_radix(s, 16),
        U128::from_str_radix(s, 16),
        u256v.div_mod(U256::from(1000000007u64)),
        u512v.div_mod(U512::from(1000000007u64)),
        u128v.div_mod(U128::from(1000000007u64)),
        u256v.full_mul(u256v),
        u256v.overflowing_pow(U256::from(5u64)),
        u256v.integer_sqrt(),
        rlp::encode(&u256v),
        rlp::decode::<U256>(buf),
        rlp::encode(&H160::zero()),
        rlp::decode::<H160>(buf),
        rlp::encode(&H256::zero()),
        rlp::decode::<H256>(buf),
        rlp::decode::<H128>(buf),
        rlp::decode::<H512>(buf),
    ));

    // ruint 1.18.0
    let a = Uint::<256, 4>::from_str(s).unwrap_or(Uint::<256, 4>::from(buf.len() as u64));
    let b = Uint::<256, 4>::from(1000000007u64);
    let c = Uint::<512, 8>::from(buf.len() as u64);
    let d = Uint::<512, 8>::from(1000000007u64);
    let e = Uint::<128, 2>::from(buf.len() as u64);
    let _ = core::hint::black_box((
        a.div_rem(b),
        a.checked_div(b),
        a.widening_mul::<256, 4, 512, 8>(b),
        a.overflowing_pow(Uint::<256, 4>::from(3u64)),
        c.div_rem(d),
        e.div_rem(Uint::<128, 2>::from(7u64)),
        format!("{a} {a:x} {c} {e}"),
        serde_json::from_str::<Uint<256, 4>>(s),
        serde_json::to_string(&a),
        rmp_serde::from_slice::<Uint<256, 4>>(buf),
        rmp_serde::to_vec(&a),
        alloy_rlp::encode(a),
        <Uint<256, 4> as alloy_rlp::Decodable>::decode(&mut &buf[..]),
    ));
}

#[inline(never)]
fn ex_trie_keccak(buf: &[u8]) {
    let mut k = Keccak256::new();
    k.update(buf);
    let h = k.finalize();
    let mut k5 = Keccak512::new();
    k5.update(buf);
    let h5 = k5.finalize();
    let mut s3 = Sha3_256::new();
    s3.update(buf);
    let hs = s3.finalize();
    core::hint::black_box((h, h5, hs));

    let nib1 = Nibbles::unpack(buf);
    let nib2 = Nibbles::unpack(&h[..]);
    let _ = core::hint::black_box((nib1.pack(), nib1.common_prefix_length(&nib2), TrieMask::new(0x1234)));

    let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::from_iter([nib2.clone()]));
    hb.add_leaf(nib1, buf);
    hb.add_branch(nib2, B256::from_slice(&h[..]), false);
    let root = hb.root();
    let proofs = hb.take_proof_nodes();
    core::hint::black_box((root, proofs, Address::ZERO, FixedBytes::<32>::ZERO, Bytes::copy_from_slice(buf), AlloyU256::ZERO));
}

#[inline(never)]
fn ex_clap_log4rs(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("test");
    if core::hint::black_box(false) {
        let m = App::new("hl")
            .version("1.0")
            .arg(Arg::with_name("chain").long("chain").takes_value(true).required(false))
            .arg(Arg::with_name("flag").short("f").multiple(true))
            .subcommand(SubCommand::with_name("run").arg(Arg::with_name("x").index(1)))
            .get_matches_from_safe(["hl", s]);
        let _ = core::hint::black_box(m);
        let _ = core::hint::black_box(log4rs::config::load_config_file(s, Default::default()));
    }
}

pub fn run_all(buf: &[u8]) {
    ex_chrono_full(buf);
    ex_uints(buf);
    ex_trie_keccak(buf);
    ex_clap_log4rs(buf);
}
