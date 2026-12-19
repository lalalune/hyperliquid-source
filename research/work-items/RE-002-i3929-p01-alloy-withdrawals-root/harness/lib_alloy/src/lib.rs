#![forbid(unsafe_code)]

use alloy_consensus::{
    Block, BlockBody, EthereumTxEnvelope, Header, Receipt, ReceiptEnvelope,
    ReceiptWithBloom, SignableTransaction, Signed, TxEip1559, TxEip2930, TxEip4844,
    TxEip4844Variant, TxEip4844WithSidecar, TxEip7702, TxEnvelope, TxLegacy,
    proofs::{calculate_receipt_root, calculate_transaction_root, ordered_trie_root_with_encoder},
};
use alloy_eip2930::{AccessList, AccessListItem};
use alloy_eips::{
    BlockId, BlockNumberOrTag,
    eip2718::{Decodable2718, Encodable2718},
    eip4844::BlobTransactionSidecar,
    eip4895::Withdrawal,
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{Address, B256, Bloom, Bytes, Keccak256, Log, LogData, Signature, U256, keccak256};
use alloy_rlp::{Decodable, Encodable, Header as RlpHeader, encode, encode_list};
use alloy_sol_types::{Panic, Revert, SolError, SolValue};
use alloy_trie::{
    BranchNodeCompact, HashBuilder, Nibbles, TrieAccount, TrieMask,
    nodes::{BranchNode, ExtensionNode, LeafNode, RlpNode, TrieNode},
    proof::{ProofRetainer, verify_proof},
    root::{ordered_trie_root, state_root, state_root_unhashed, storage_root_unhashed},
};
use keccak_asm::{Digest, Keccak256 as AsmKeccak256, Keccak512 as AsmKeccak512, Sha3_256, Sha3_512};
use std::hint::black_box;

#[inline(never)]
pub fn exercise_trie(keys: &[(Nibbles, Vec<u8>)], raw_pairs: &[(B256, Vec<u8>)]) -> (B256, usize) {
    let mut hb = HashBuilder::default();
    for (k, v) in keys {
        hb.add_leaf(k.clone(), v);
    }
    let r1 = hb.root();
    let updates = hb.split();

    let mut hb_proof = HashBuilder::default().with_proof_retainer(ProofRetainer::from_iter(
        keys.iter().map(|(k, _)| k.clone()),
    ));
    for (k, v) in keys {
        hb_proof.add_leaf(k.clone(), v);
    }
    let r2 = hb_proof.root();
    let proof_nodes = hb_proof.take_proof_nodes();

    let mut hb_branch = HashBuilder::default().with_updates(true);
    for (k, v) in keys {
        if v.len() == 32 {
            hb_branch.add_branch(k.clone(), B256::from_slice(v), true);
        } else {
            hb_branch.add_leaf(k.clone(), v);
        }
    }
    let r3 = hb_branch.root();

    let vals: Vec<Bytes> = raw_pairs.iter().map(|(_, v)| Bytes::copy_from_slice(v)).collect();
    let r4 = ordered_trie_root(&vals);
    let r5 = storage_root_unhashed(raw_pairs.iter().map(|(k, v)| (*k, U256::from_be_slice(v))));
    let r6 = state_root_unhashed(raw_pairs.iter().map(|(k, _)| {
        (
            Address::from_slice(&k[..20]),
            TrieAccount {
                nonce: 1,
                balance: U256::from(2),
                storage_root: r1,
                code_hash: r2,
            },
        )
    }));
    let r7 = state_root(raw_pairs.iter().map(|(k, _)| {
        (
            *k,
            TrieAccount {
                nonce: 1,
                balance: U256::from(2),
                storage_root: r1,
                code_hash: r2,
            },
        )
    }));

    let mut buf = Vec::new();
    let leaf = LeafNode::new(Nibbles::unpack(r1), r2.as_slice().to_vec());
    leaf.encode(&mut buf);
    let _ = LeafNode::decode(&mut buf.as_slice());

    buf.clear();
    let ext = ExtensionNode::new(Nibbles::unpack(r2), RlpNode::word_rlp(&r3));
    ext.encode(&mut buf);
    let _ = ExtensionNode::decode(&mut buf.as_slice());

    buf.clear();
    let branch = BranchNode::new(vec![RlpNode::word_rlp(&r1), RlpNode::word_rlp(&r2)], TrieMask::new(0b11));
    branch.encode(&mut buf);
    let _ = BranchNode::decode(&mut buf.as_slice());

    let compact = BranchNodeCompact::new(
        TrieMask::new(0b11),
        TrieMask::new(0b01),
        TrieMask::new(0b10),
        vec![r1, r2],
        Some(r3),
    );
    let _ = TrieNode::decode(&mut buf.as_slice());

    let proof_vec: Vec<Bytes> = proof_nodes.into_nodes_sorted().into_iter().map(|(_, v)| v).collect();
    if let Some((k, v)) = keys.first() {
        let _ = verify_proof(r2, k.clone(), Some(v.clone()), proof_vec.iter());
    }

    black_box((r1, r2, r3, r4, r5, r6, r7, updates, compact));
    (r1, proof_vec.len())
}

#[inline(never)]
pub fn exercise_nybbles(raw: &[u8]) -> usize {
    let mut n = Nibbles::unpack(raw);
    let packed = n.pack();
    let mut out = Vec::new();
    n.pack_to(&mut out);
    let masked: Vec<u8> = raw.iter().map(|b| b & 0x0f).collect();
    let n2 = Nibbles::from_nibbles(&masked);
    let cpl = n.common_prefix_length(&n2);
    let joined = n.join(&n2);
    let sliced = joined.slice(1..joined.len().max(1));
    let inc = sliced.increment();
    n.push(0x0a);
    let popped = n.pop();
    let rlp = encode(&n);
    let dec = Nibbles::unpack(&rlp);
    let js = serde_json::to_string(&n).unwrap_or_default();
    let from_js: Result<Nibbles, _> = serde_json::from_str(&js);
    black_box((packed, out, cpl, inc, popped, dec, from_js));
    rlp.len()
}

#[inline(never)]
pub fn exercise_consensus(raw: &[u8], sig: Signature) -> usize {
    let access_list = AccessList(vec![AccessListItem {
        address: Address::ZERO,
        storage_keys: vec![B256::ZERO],
    }]);
    let auth = SignedAuthorization::new_unchecked(
        Authorization {
            chain_id: U256::from(1),
            address: Address::ZERO,
            nonce: 0,
        },
        0,
        U256::from(1),
        U256::from(2),
    );

    let legacy = TxLegacy {
        chain_id: Some(1),
        nonce: 1,
        gas_price: 2,
        gas_limit: 21000,
        to: alloy_primitives::TxKind::Call(Address::ZERO),
        value: U256::from(3),
        input: Bytes::copy_from_slice(raw),
    };
    let eip2930 = TxEip2930 {
        chain_id: 1,
        nonce: 1,
        gas_price: 2,
        gas_limit: 21000,
        to: alloy_primitives::TxKind::Call(Address::ZERO),
        value: U256::from(3),
        access_list: access_list.clone(),
        input: Bytes::copy_from_slice(raw),
    };
    let eip1559 = TxEip1559 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 21000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 2,
        to: alloy_primitives::TxKind::Call(Address::ZERO),
        value: U256::from(3),
        access_list: access_list.clone(),
        input: Bytes::copy_from_slice(raw),
    };
    let eip4844 = TxEip4844 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 21000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 2,
        to: Address::ZERO,
        value: U256::from(3),
        access_list: access_list.clone(),
        blob_versioned_hashes: vec![B256::ZERO],
        max_fee_per_blob_gas: 5,
        input: Bytes::copy_from_slice(raw),
    };
    let eip7702 = TxEip7702 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 21000,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 2,
        to: Address::ZERO,
        value: U256::from(3),
        access_list: access_list.clone(),
        authorization_list: vec![auth.clone()],
        input: Bytes::copy_from_slice(raw),
    };

    let s_leg = Signed::new_unhashed(legacy.clone(), sig);
    let s_2930 = Signed::new_unhashed(eip2930.clone(), sig);
    let s_1559 = Signed::new_unhashed(eip1559.clone(), sig);
    let s_4844 = Signed::new_unhashed(TxEip4844Variant::TxEip4844(eip4844.clone()), sig);
    let s_7702 = Signed::new_unhashed(eip7702.clone(), sig);

    let envs = vec![
        TxEnvelope::Legacy(s_leg.clone()),
        TxEnvelope::Eip2930(s_2930.clone()),
        TxEnvelope::Eip1559(s_1559.clone()),
        TxEnvelope::Eip4844(s_4844.clone()),
        TxEnvelope::Eip7702(s_7702.clone()),
    ];

    let mut total = 0usize;
    for env in &envs {
        let mut buf = Vec::new();
        env.encode_2718(&mut buf);
        total += buf.len();
        let mut slice = buf.as_slice();
        let _ = TxEnvelope::decode_2718(&mut slice);
        let mut rlp_buf = Vec::new();
        env.encode(&mut rlp_buf);
        let _ = TxEnvelope::decode(&mut rlp_buf.as_slice());
        let js = serde_json::to_string(env).unwrap_or_default();
        let _: Result<TxEnvelope, _> = serde_json::from_str(&js);
    }

    let _ = legacy.signature_hash();
    let _ = eip2930.signature_hash();
    let _ = eip1559.signature_hash();
    let _ = eip4844.signature_hash();
    let _ = eip7702.signature_hash();

    let mut hbuf = Vec::new();
    let hdr = Header::default();
    hdr.encode(&mut hbuf);
    let _ = Header::decode(&mut hbuf.as_slice());
    let _ = hdr.hash_slow();

    let log = Log {
        address: Address::ZERO,
        data: LogData::new_unchecked(vec![B256::ZERO], Bytes::copy_from_slice(raw)),
    };
    let receipt = Receipt {
        status: true.into(),
        cumulative_gas_used: 21000,
        logs: vec![log.clone()],
    };
    let rwb = ReceiptWithBloom::new(receipt.clone(), Bloom::ZERO);
    let renvs = vec![
        ReceiptEnvelope::Legacy(rwb.clone()),
        ReceiptEnvelope::Eip2930(rwb.clone()),
        ReceiptEnvelope::Eip1559(rwb.clone()),
        ReceiptEnvelope::Eip4844(rwb.clone()),
        ReceiptEnvelope::Eip7702(rwb),
    ];
    for re in &renvs {
        let mut buf = Vec::new();
        re.encode_2718(&mut buf);
        let _ = ReceiptEnvelope::decode_2718(&mut buf.as_slice());
        let mut rbuf = Vec::new();
        re.encode(&mut rbuf);
        let _ = ReceiptEnvelope::decode(&mut rbuf.as_slice());
    }

    let tx_root = calculate_transaction_root(&envs);
    let rc_root = calculate_receipt_root(&renvs);
    let ord_root = ordered_trie_root_with_encoder(&envs, |tx, out| tx.encode_2718(out));

    let body: BlockBody<TxEnvelope, Header> = BlockBody {
        transactions: envs.clone(),
        ommers: vec![hdr.clone()],
        withdrawals: Some(vec![Withdrawal::default()].into()),
    };
    let blk = Block::new(hdr, body);
    let mut bbuf = Vec::new();
    blk.encode(&mut bbuf);
    let _ = Block::<TxEnvelope>::decode(&mut bbuf.as_slice());

    let acct = TrieAccount {
        nonce: 1,
        balance: U256::from(42),
        storage_root: tx_root,
        code_hash: rc_root,
    };
    let mut abuf = Vec::new();
    acct.encode(&mut abuf);
    let _ = TrieAccount::decode(&mut abuf.as_slice());

    let _ = EthereumTxEnvelope::<TxEip4844WithSidecar>::decode_2718(&mut raw.to_vec().as_slice());
    let _ = BlobTransactionSidecar::decode(&mut raw.to_vec().as_slice());
    let _ = RlpHeader::decode(&mut raw.to_vec().as_slice());
    let mut lbuf = Vec::new();
    encode_list::<_, TxEnvelope>(&envs, &mut lbuf);
    let mut lbuf2 = Vec::new();
    encode_list::<_, Log>(&[log], &mut lbuf2);
    let mut lbuf3 = Vec::new();
    encode_list::<_, AccessListItem>(&access_list.0, &mut lbuf3);
    let mut lbuf4 = Vec::new();
    encode_list::<_, SignedAuthorization>(&[auth], &mut lbuf4);

    let js_bid = serde_json::to_string(&BlockId::Number(BlockNumberOrTag::Latest)).unwrap_or_default();
    let _: Result<BlockId, _> = serde_json::from_str(&js_bid);

    black_box((tx_root, rc_root, ord_root, lbuf, lbuf2, lbuf3, lbuf4, bbuf, abuf));
    total
}

#[inline(never)]
pub fn exercise_keccak_and_sol(raw: &[u8]) -> B256 {
    let h1 = keccak256(raw);
    let mut k = Keccak256::new();
    k.update(raw);
    k.update(h1.as_slice());
    let h2 = k.finalize();

    let mut ak256 = AsmKeccak256::new();
    ak256.update(raw);
    let r256 = ak256.finalize();

    let mut ak512 = AsmKeccak512::new();
    ak512.update(raw);
    let r512 = ak512.finalize();

    let mut s256 = Sha3_256::new();
    s256.update(raw);
    let sr256 = s256.finalize();

    let mut s512 = Sha3_512::new();
    s512.update(raw);
    let sr512 = s512.finalize();

    let rev = Revert::from("reverted");
    let enc_rev = rev.abi_encode();
    let dec_rev = Revert::abi_decode(&enc_rev);
    let pan = Panic::from(0x11u64);
    let enc_pan = pan.abi_encode();
    let dec_pan = Panic::abi_decode(&enc_pan);
    let tup = (Address::ZERO, U256::from(123u64), Bytes::copy_from_slice(raw));
    let enc_tup = tup.abi_encode();
    let dec_tup = <(Address, U256, Bytes)>::abi_decode(&enc_tup);

    black_box((h1, h2, r256, r512, sr256, sr512, dec_rev, dec_pan, dec_tup));
    h2
}

pub fn exercise_withdrawals_a(w: &[alloy_eips::eip4895::Withdrawal]) -> B256 {
    alloy_consensus::proofs::calculate_withdrawals_root(w)
}

pub fn exercise_withdrawals_b(w: &[alloy_eips::eip4895::Withdrawal]) -> B256 {
    alloy_consensus::proofs::calculate_withdrawals_root(&w[1..])
}
