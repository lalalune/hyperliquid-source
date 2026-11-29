#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use alloy_consensus::{Header, TxEip1559, TxEip2930, TxEip4844, TxLegacy, TxEnvelope};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use alloy_sol_types::SolValue;
use axum::extract::{Path as AxPath, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use bitvec::prelude::*;
use curve25519_dalek_ng::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek_ng::edwards::CompressedEdwardsY;
use curve25519_dalek_ng::ristretto::CompressedRistretto;
use curve25519_dalek_ng::scalar::Scalar;
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rust_decimal::Decimal;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::str::FromStr;
use sysinfo::{CpuExt, DiskExt, NetworkExt, NetworksExt, ProcessExt, System, SystemExt};

#[inline(never)]
fn ex_decimal_bitvec_rand(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("123.456");
    let d1 = Decimal::from_str(s).unwrap_or_else(|_| Decimal::new(buf.len() as i64, 2));
    let d2 = Decimal::from_scientific(s).unwrap_or(Decimal::ONE);
    let _ = core::hint::black_box((
        d1.checked_add(d2),
        d1.checked_sub(d2),
        d1.checked_mul(d2),
        d1.checked_div(d2),
        d1.checked_rem(d2),
        d1.round_dp(4),
        d1.normalize(),
        d1.to_string(),
        serde_json::to_string(&d1),
        serde_json::from_str::<Decimal>(s),
    ));

    let mut bv: BitVec<u8, Msb0> = BitVec::from_slice(buf);
    bv.push(true);
    bv.extend_from_bitslice(bits![u8, Msb0; 1, 0, 1, 1]);
    let mut bv2: BitVec<usize, Lsb0> = BitVec::repeat(false, 128);
    bv2.set(3, true);
    let _ = core::hint::black_box((bv.count_ones(), bv.first_one(), bv.last_one(), bv2.count_zeros(), bv2.load_le::<u64>()));

    let mut rng = StdRng::seed_from_u64(buf.len() as u64);
    let mut tmp = [0u8; 32];
    rng.fill(&mut tmp);
    let _ = core::hint::black_box((rng.gen::<u64>(), rng.gen_range(0u64..1000), tmp));
}

#[inline(never)]
fn ex_crypto_compress_regex_idna(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("example.com");
    let mut b32 = [0u8; 32];
    let n = buf.len().min(32);
    b32[..n].copy_from_slice(&buf[..n]);
    let sc = Scalar::from_bytes_mod_order(b32);
    let pt = &sc * &ED25519_BASEPOINT_TABLE;
    let comp = pt.compress();
    let _ = core::hint::black_box((
        comp.decompress(),
        CompressedEdwardsY(b32).decompress(),
        CompressedRistretto(b32).decompress(),
        sc.invert(),
    ));

    let lz = lz4_flex::compress_prepend_size(buf);
    let _ = core::hint::black_box(lz4_flex::decompress_size_prepended(&lz));
    let lz2 = lz4_flex::block::compress(buf);
    let _ = core::hint::black_box(lz4_flex::block::decompress(&lz2, buf.len() + 64));

    let mut gze = GzEncoder::new(Vec::new(), Compression::default());
    let _ = gze.write_all(buf);
    if let Ok(comp_gz) = gze.finish() {
        let mut out = Vec::new();
        let _ = GzDecoder::new(&comp_gz[..]).read_to_end(&mut out);
        core::hint::black_box(out);
    }
    let mut zle = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = zle.write_all(buf);
    if let Ok(comp_zl) = zle.finish() {
        let mut out = Vec::new();
        let _ = ZlibDecoder::new(&comp_zl[..]).read_to_end(&mut out);
        core::hint::black_box(out);
    }

    if let Ok(re) = regex::Regex::new(s) {
        let _ = core::hint::black_box((re.is_match(s), re.find(s), re.captures(s), re.replace_all(s, "x").into_owned()));
    }
    let _ = core::hint::black_box(idna::domain_to_ascii(s));
    let _ = core::hint::black_box(idna::domain_to_unicode(s));
}

#[inline(never)]
fn ex_alloy_sol_consensus(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("{}");
    let enc = (Address::ZERO, U256::from(buf.len() as u64), B256::ZERO, Bytes::copy_from_slice(buf)).abi_encode();
    let _ = core::hint::black_box(<(Address, U256, B256, Bytes)>::abi_decode(&enc));
    let _ = core::hint::black_box(<(Address, U256, B256, Bytes)>::abi_decode_validate(&enc));

    let mut out = Vec::new();
    let hdr = Header::default();
    hdr.encode(&mut out);
    let _ = core::hint::black_box(Header::decode(&mut &out[..]));
    let _ = core::hint::black_box((
        TxLegacy::decode(&mut &buf[..]),
        TxEip2930::decode(&mut &buf[..]),
        TxEip1559::decode(&mut &buf[..]),
        TxEip4844::decode(&mut &buf[..]),
        TxEnvelope::decode(&mut &buf[..]),
        serde_json::from_str::<TxEnvelope>(s),
        serde_json::from_str::<Header>(s),
    ));
}

#[inline(never)]
fn ex_sysinfo_jsonrpsee_axum(buf: &[u8]) {
    let s = std::str::from_utf8(buf).unwrap_or("{}");
    if core::hint::black_box(false) {
        let mut sys = System::new_all();
        sys.refresh_all();
        let _ = core::hint::black_box((
            sys.total_memory(),
            sys.used_memory(),
            sys.cpus().iter().map(|c| c.cpu_usage()).sum::<f32>(),
            sys.disks().iter().map(|d| d.available_space()).sum::<u64>(),
            sys.networks().iter().map(|(_, n)| n.received()).sum::<u64>(),
            sys.processes().iter().map(|(_, p)| p.memory()).sum::<u64>(),
        ));

        let _ = core::hint::black_box(serde_json::from_str::<jsonrpsee_types::Request<'_>>(s));
        let _ = core::hint::black_box(serde_json::from_str::<jsonrpsee_types::Response<'_, serde_json::Value>>(s));
        let _ = core::hint::black_box(serde_json::from_str::<jsonrpsee_types::ErrorObjectOwned>(s));
        let mut module = jsonrpsee_core::server::Methods::new();
        let _ = core::hint::black_box(&mut module);

        async fn h_get(
            State(st): State<u64>,
            AxPath(id): AxPath<String>,
            Query(q): Query<HashMap<String, String>>,
        ) -> Json<(u64, String, usize)> {
            Json((st, id, q.len()))
        }
        async fn h_post(Json(v): Json<serde_json::Value>) -> Json<serde_json::Value> {
            Json(v)
        }
        let app: Router = Router::new()
            .route("/info/:id", get(h_get))
            .route("/exchange", post(h_post))
            .with_state(42u64);
        core::hint::black_box(app);
    }
}

pub fn run_all(buf: &[u8]) {
    ex_decimal_bitvec_rand(buf);
    ex_crypto_compress_regex_idna(buf);
    ex_alloy_sol_consensus(buf);
    ex_sysinfo_jsonrpsee_axum(buf);
}
