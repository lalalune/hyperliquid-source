use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn ex_ark_k256_secp_blst() {
    // ark-ff 0.5.0 + ark-ec 0.5.0 + ark-bn254 0.5.0
    use ark_ec::pairing::Pairing;
    use ark_ec::{CurveGroup, PrimeGroup};
    use ark_ff::Field;
    let g1 = ark_bn254::G1Projective::generator();
    let g2 = ark_bn254::G2Projective::generator();
    let s1 = ark_bn254::Fr::from(123456789u64);
    let s2 = s1.inverse().unwrap_or(s1);
    let p1 = (g1 * s1).into_affine();
    let p2 = (g2 * s2).into_affine();
    let pair = ark_bn254::Bn254::pairing(p1, p2);
    let fq = ark_bn254::Fq::from(987654321u64).pow([17u64]);
    black_box((pair, fq));

    // k256 0.13.3
    use k256::ecdsa::signature::Signer;
    let sk = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let vk = sk.verifying_key();
    let sig: k256::ecdsa::Signature = sk.sign(b"hyperliquid");
    let rec = sk.sign_prehash_recoverable(&[3u8; 32]);
    if let Ok((rsig, rid)) = rec {
        let _ = black_box(k256::ecdsa::VerifyingKey::recover_from_prehash(&[3u8; 32], &rsig, rid));
    }
    black_box((vk, sig));

    // secp256k1 0.29.0
    let secp = secp256k1::Secp256k1::new();
    let ssk = secp256k1::SecretKey::from_slice(&[5u8; 32]).unwrap();
    let msg = secp256k1::Message::from_digest([9u8; 32]);
    let ssig = secp.sign_ecdsa_recoverable(&msg, &ssk);
    let _ = black_box(secp.recover_ecdsa(&msg, &ssig));

    // blst 0.3.16
    let ikm = [42u8; 32];
    if let Ok(bsk) = blst::min_pk::SecretKey::key_gen(&ikm, &[]) {
        let bpk = bsk.sk_to_pk();
        let bsig = bsk.sign(b"hl", b"DST", &[]);
        let _ = black_box(bsig.verify(true, b"hl", b"DST", &[], &bpk, true));
    }
}

fn ex_lz4_bitvec_sysinfo_nybbles_alloy() {
    // lz4_flex 0.11.6
    let src = vec![0x41u8; 4096];
    let c1 = lz4_flex::compress_prepend_size(black_box(&src));
    let d1 = lz4_flex::decompress_size_prepended(&c1);
    let c2 = lz4_flex::block::compress(black_box(&src));
    let d2 = lz4_flex::block::decompress(&c2, src.len());
    black_box((d1, d2));

    // bitvec 1.0.1
    use bitvec::prelude::*;
    let mut bv1 = bitvec![u8, Msb0; 0; 128];
    bv1.set(3, true);
    bv1.push(true);
    bv1.extend_from_bitslice(bits![u8, Msb0; 1, 0, 1, 1]);
    let mut bv2 = bitvec![u64, Lsb0; 1; 128];
    bv2.resize(200, false);
    let _ = black_box((bv1.count_ones(), bv2.count_zeros(), bv1.into_vec(), bv2.into_vec()));

    // sysinfo 0.29.11
    use sysinfo::{NetworksExt, SystemExt};
    let mut sys = sysinfo::System::new();
    sys.refresh_cpu();
    sys.refresh_memory();
    sys.refresh_disks_list();
    sys.refresh_networks_list();
    black_box((sys.total_memory(), sys.used_memory(), sys.disks().len(), sys.networks().iter().count()));

    // nybbles 0.4.8 + alloy-trie 0.9.5 + alloy-rlp 0.3.13 + alloy-sol-types 1.6.1
    let raw = [0xabu8; 32];
    let mut nib = nybbles::Nibbles::unpack(black_box(&raw[..]));
    let nib2 = nybbles::Nibbles::from_nibbles(black_box(&[1u8, 2, 3, 15, 0, 9][..]));
    let cpl = nib.common_prefix_length(&nib2);
    let pk = nib.slice(2..20).pack();
    nib.push(0xa);
    let _ = black_box((cpl, pk, nib.pop(), nib.increment(), nib.join(&nib2)));

    let mut hb = alloy_trie::HashBuilder::default();
    let k1 = nybbles::Nibbles::unpack(&[1u8; 32]);
    let k2 = nybbles::Nibbles::unpack(&[2u8; 32]);
    hb.add_leaf(k1, b"val1");
    hb.add_leaf(k2, b"val2");
    let root = hb.root();
    let (_, updates) = hb.split();
    let _ = black_box((root, updates));

    let mut rlp_buf = Vec::new();
    alloy_rlp::Encodable::encode(&alloy_primitives::U256::from(123456789u64), &mut rlp_buf);
    let mut sl = rlp_buf.as_slice();
    let _ = black_box(<alloy_primitives::U256 as alloy_rlp::Decodable>::decode(&mut sl));

    use alloy_sol_types::SolValue;
    let enc = (alloy_primitives::Address::ZERO, alloy_primitives::U256::from(99u64), true).abi_encode();
    let dec = <(alloy_primitives::Address, alloy_primitives::U256, bool)>::abi_decode(&enc);
    black_box((enc, dec));

    // jsonrpsee-types 0.26.1
    let req = jsonrpsee_types::Request::borrowed("eth_blockNumber", None, jsonrpsee_types::Id::Number(1));
    if let Ok(s) = serde_json::to_string(&req) {
        let _ = black_box(serde_json::from_str::<jsonrpsee_types::Request<'_>>(&s));
    }

    // revm 41.0.0
    use revm::{Context, ExecuteEvm, MainBuilder, MainContext};
    let mut db = revm::database::EmptyDB::default();
    let mut evm = Context::mainnet().with_db(&mut db).build_mainnet();
    let _ = black_box(evm.transact_one(revm::context::TxEnv::default()));
}

fn main() {
    ex_ark_k256_secp_blst();
    ex_lz4_bitvec_sysinfo_nybbles_alloy();
}
