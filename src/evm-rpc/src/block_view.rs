//! The header, roots, hash, size and JSON of a HyperEVM block, as the block builder
//! `0x29a6b90` seals it and the block replies of node #115 show it (`0x1720370`, `0x299e250`).
//!
//! Evidence: `research/work-items/RE-012-i11361-block-seal`.

use std::fmt::Write as _;

use evm::keccak256;

use crate::handlers::{logs_bloom, RpcLog};
use crate::system_tx::{
    rlp_encode_bytes, rlp_encode_length, rlp_encode_u64, rlp_encode_u8, rlp_wrap_list,
};

/// Keccak-256 of the empty RLP list (`0x457d80`).
pub const EMPTY_OMMERS_HASH: [u8; 32] = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

/// Root of the empty trie (`0x457c40`), which is also the root of the empty withdrawals list.
pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

/// What differs between the headers of two blocks. The builder sets every other field to
/// the same value (`0x29a8fc2..0x29a9288`): no ommers and no withdrawals, a zero state root,
/// beneficiary, difficulty, mix hash, nonce, blob gas and parent beacon root, and no extra data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    pub parent_hash: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub logs_bloom: [u8; 256],
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub base_fee_per_gas: u64,
}

impl BlockHeader {
    /// The RLP list that `0x1427910` writes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(600);
        rlp_encode_bytes(&mut out, &self.parent_hash);
        rlp_encode_bytes(&mut out, &EMPTY_OMMERS_HASH);
        rlp_encode_bytes(&mut out, &[0; 20]);
        rlp_encode_bytes(&mut out, &[0; 32]);
        rlp_encode_bytes(&mut out, &self.transactions_root);
        rlp_encode_bytes(&mut out, &self.receipts_root);
        rlp_encode_bytes(&mut out, &self.logs_bloom);
        rlp_encode_u64(&mut out, 0);
        for value in [self.number, self.gas_limit, self.gas_used, self.timestamp] {
            rlp_encode_u64(&mut out, value);
        }
        rlp_encode_bytes(&mut out, &[]);
        rlp_encode_bytes(&mut out, &[0; 32]);
        rlp_encode_bytes(&mut out, &[0; 8]);
        rlp_encode_u64(&mut out, self.base_fee_per_gas);
        rlp_encode_bytes(&mut out, &EMPTY_ROOT);
        rlp_encode_u64(&mut out, 0);
        rlp_encode_u64(&mut out, 0);
        rlp_encode_bytes(&mut out, &[0; 32]);
        rlp_wrap_list(&out)
    }

    /// The block hash (`0x1426dc0`).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        keccak256(&self.encode())
    }

    /// The length of the block in RLP: the header, the transactions, and the two empty
    /// lists of ommers and withdrawals (`0x17203ec..0x1720690`).
    #[must_use]
    pub fn block_size(&self, transactions: &[Vec<u8>]) -> usize {
        let mut list = Vec::new();
        for raw in transactions {
            // A typed transaction is a byte string inside a block (`0x1756750`).
            if raw.first().is_some_and(|byte| *byte < 0xc0) {
                rlp_encode_length(&mut list, raw.len(), 0x80);
            }
            list.extend_from_slice(raw);
        }
        let payload = [self.encode(), rlp_wrap_list(&list), vec![0xc0, 0xc0]].concat();
        rlp_wrap_list(&payload).len()
    }

    /// The object of `eth_getBlockByNumber` and `eth_getBlockByHash` (`0x299e250`, `0x22db990`).
    /// `transactions` is the finished JSON array of hashes or of objects.
    #[must_use]
    pub fn block_json(&self, hash: &[u8; 32], size: usize, transactions: &str) -> String {
        let mut out = String::with_capacity(2048 + transactions.len());
        let fixed = |out: &mut String, key: &str, bytes: &[u8]| {
            let _ = write!(out, r#""{key}":"0x"#);
            for byte in bytes {
                let _ = write!(out, "{byte:02x}");
            }
            out.push_str("\",");
        };
        let number = |out: &mut String, key: &str, value: u64| {
            let _ = write!(out, r#""{key}":"{value:#x}","#);
        };
        out.push('{');
        fixed(&mut out, "hash", hash);
        fixed(&mut out, "parentHash", &self.parent_hash);
        fixed(&mut out, "sha3Uncles", &EMPTY_OMMERS_HASH);
        fixed(&mut out, "miner", &[0; 20]);
        fixed(&mut out, "stateRoot", &[0; 32]);
        fixed(&mut out, "transactionsRoot", &self.transactions_root);
        fixed(&mut out, "receiptsRoot", &self.receipts_root);
        fixed(&mut out, "logsBloom", &self.logs_bloom);
        number(&mut out, "difficulty", 0);
        number(&mut out, "number", self.number);
        number(&mut out, "gasLimit", self.gas_limit);
        number(&mut out, "gasUsed", self.gas_used);
        number(&mut out, "timestamp", self.timestamp);
        fixed(&mut out, "extraData", &[]);
        fixed(&mut out, "mixHash", &[0; 32]);
        fixed(&mut out, "nonce", &[0; 8]);
        number(&mut out, "baseFeePerGas", self.base_fee_per_gas);
        fixed(&mut out, "withdrawalsRoot", &EMPTY_ROOT);
        number(&mut out, "blobGasUsed", 0);
        number(&mut out, "excessBlobGas", 0);
        fixed(&mut out, "parentBeaconBlockRoot", &[0; 32]);
        number(&mut out, "size", size as u64);
        let _ = write!(out, r#""uncles":[],"transactions":{transactions},"withdrawals":[]}}"#);
        out
    }
}

/// The EIP-2718 bytes of a receipt, a leaf of the receipts trie (`0x43144e0`).
#[must_use]
pub fn encode_receipt(tx_type: u8, success: bool, cumulative_gas: u64, logs: &[RpcLog]) -> Vec<u8> {
    let mut rows = Vec::new();
    for log in logs {
        let mut topics = Vec::new();
        for topic in &log.topics {
            rlp_encode_bytes(&mut topics, topic);
        }
        let mut row = Vec::new();
        rlp_encode_bytes(&mut row, &log.address);
        row.extend(rlp_wrap_list(&topics));
        rlp_encode_bytes(&mut row, &log.data);
        rows.extend(rlp_wrap_list(&row));
    }
    let mut body = Vec::new();
    rlp_encode_u8(&mut body, u8::from(success));
    rlp_encode_u64(&mut body, cumulative_gas);
    rlp_encode_bytes(&mut body, &logs_bloom(logs));
    body.extend(rlp_wrap_list(&rows));
    let mut out = if tx_type == 0 { Vec::new() } else { vec![tx_type] };
    out.extend(rlp_wrap_list(&body));
    out
}

/// The root of the Merkle Patricia trie from the RLP of each index to its item
/// (`0x43140f0` for transactions, `0x43144e0` for receipts).
#[must_use]
pub fn ordered_trie_root(items: &[Vec<u8>]) -> [u8; 32] {
    if items.is_empty() {
        return EMPTY_ROOT;
    }
    let mut leaves: Vec<(Vec<u8>, &[u8])> = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let mut key = Vec::new();
            rlp_encode_u64(&mut key, index as u64);
            (key.iter().flat_map(|byte| [byte >> 4, byte & 15]).collect(), item.as_slice())
        })
        .collect();
    leaves.sort();
    keccak256(&trie_node(&leaves, 0))
}

/// The RLP of the node over sorted `leaves` that share their first `depth` nibbles.
/// No key is a prefix of another one, so a branch never has a value.
fn trie_node(leaves: &[(Vec<u8>, &[u8])], depth: usize) -> Vec<u8> {
    let (first, last) = (&leaves[0].0[depth..], &leaves[leaves.len() - 1].0[depth..]);
    let mut out = Vec::new();
    if leaves.len() == 1 {
        rlp_encode_bytes(&mut out, &nibble_path(first, true));
        rlp_encode_bytes(&mut out, leaves[0].1);
        return rlp_wrap_list(&out);
    }
    let shared = first.iter().zip(last).take_while(|(a, b)| a == b).count();
    if shared > 0 {
        rlp_encode_bytes(&mut out, &nibble_path(&first[..shared], false));
        push_child(&mut out, &trie_node(leaves, depth + shared));
        return rlp_wrap_list(&out);
    }
    for nibble in 0..16 {
        let start = leaves.partition_point(|(key, _)| key[depth] < nibble);
        let end = leaves.partition_point(|(key, _)| key[depth] <= nibble);
        if start == end {
            out.push(0x80);
        } else {
            push_child(&mut out, &trie_node(&leaves[start..end], depth + 1));
        }
    }
    out.push(0x80);
    rlp_wrap_list(&out)
}

/// A node of less than 32 bytes stands in its parent itself, any other by its hash.
fn push_child(out: &mut Vec<u8>, node: &[u8]) {
    if node.len() < 32 {
        out.extend_from_slice(node);
    } else {
        rlp_encode_bytes(out, &keccak256(node));
    }
}

/// The hex-prefix encoding of a path: a flag nibble for leaves and for odd lengths.
fn nibble_path(nibbles: &[u8], leaf: bool) -> Vec<u8> {
    let odd = nibbles.len() % 2 == 1;
    let flag = u8::from(leaf) * 2 + u8::from(odd);
    let mut path = vec![flag];
    if !odd {
        path.push(0);
    }
    path.extend_from_slice(nibbles);
    path.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
}
