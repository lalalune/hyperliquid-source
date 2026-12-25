//! Block checks at #115 0x41d5d90. A seal alone is insufficient. The empty
//! ommer list is enforced in the wire type, then the ordered transaction and
//! withdrawals tries are recomputed. No sender recovery or EVM execution.

use super::keccak::keccak256;
use super::*;

// An RLP sequence under construction. A byte string and a nested sequence
// have different length tags. Unsigned values omit all leading zero bytes.
#[derive(Default)]
struct Rlp(Vec<u8>);

fn significant(value: &[u8]) -> &[u8] {
    &value[value.iter().take_while(|&&b| b == 0).count()..]
}

impl Rlp {
    fn frame(&mut self, base: u8, body: &[u8]) {
        if body.len() < 56 {
            self.0.push(base + body.len() as u8);
        } else {
            let length = body.len().to_be_bytes();
            let prefix = significant(&length);
            self.0.push(base + 55 + prefix.len() as u8);
            self.0.extend_from_slice(prefix);
        }
        self.0.extend_from_slice(body);
    }

    fn bytes(&mut self, value: &[u8]) {
        if value.len() == 1 && value[0] < 128 {
            self.0.push(value[0]);
        } else {
            self.frame(0x80, value);
        }
    }

    fn uint(&mut self, value: impl Into<u128>) {
        self.bytes(significant(&value.into().to_be_bytes()));
    }

    fn word(&mut self, n: &Word) {
        self.bytes(significant(&n.0));
    }

    fn list(&mut self, items: Self) {
        self.frame(0xc0, &items.0);
    }

    fn finish(self) -> Vec<u8> {
        let mut outer = Self::default();
        outer.list(self);
        outer.0
    }

    fn access_list(&mut self, rows: &[Access]) {
        let mut items = Self::default();
        for row in rows {
            let mut item = Self::default();
            item.bytes(&row.address.0);
            item.hashes(&row.storage_keys);
            items.list(item);
        }
        self.list(items);
    }

    fn hashes(&mut self, rows: &[Word]) {
        let mut items = Self::default();
        for hash in rows {
            items.bytes(&hash.0);
        }
        self.list(items);
    }

    fn authorizations(&mut self, rows: &[Authorization]) {
        let mut items = Self::default();
        for row in rows {
            let mut item = Self::default();
            item.word(&row.chain_id);
            item.bytes(&row.address.0);
            item.uint(row.nonce.0);
            item.uint(row.y_parity.0);
            item.word(&row.r);
            item.word(&row.s);
            items.list(item);
        }
        self.list(items);
    }

    fn child(&mut self, encoded: &[u8]) {
        if encoded.len() < 32 {
            self.0.extend_from_slice(encoded);
        } else {
            self.bytes(&keccak256(encoded));
        }
    }
}

impl Header {
    /// The 0x1427910 field order. Optional fields contribute only when present.
    pub fn seal_hash(&self) -> Word {
        let mut r = Rlp::default();
        r.bytes(&self.parent_hash.0);
        r.bytes(&self.ommers_hash.0);
        r.bytes(&self.miner.0);
        r.bytes(&self.state_root.0);
        r.bytes(&self.transactions_root.0);
        r.bytes(&self.receipts_root.0);
        r.bytes(&self.logs_bloom.0);
        r.word(&self.difficulty);
        r.uint(self.number.0);
        r.uint(self.gas_limit.0);
        r.uint(self.gas_used.0);
        r.uint(self.timestamp.0);
        r.bytes(&self.extra_data.0);
        r.bytes(&self.mix_hash.0);
        r.bytes(&self.nonce.0);
        if let Some(n) = self.base_fee_per_gas {
            r.uint(n.0);
        }
        if let Some(root) = self.withdrawals_root {
            r.bytes(&root.0);
        }
        if let Some(n) = self.blob_gas_used {
            r.uint(n.0);
        }
        if let Some(n) = self.excess_blob_gas {
            r.uint(n.0);
        }
        for hash in [
            self.parent_beacon_block_root,
            self.requests_hash,
            self.block_access_list_hash,
        ]
        .into_iter()
        .flatten()
        {
            r.bytes(&hash.0);
        }
        if let Some(n) = self.slot_number {
            r.uint(n.0);
        }
        Fixed(keccak256(&r.finish()))
    }
}

impl SignedTransaction {
    /// Cached by #115 at checkpoint admission for block and mempool rows.
    pub fn transaction_hash(&self) -> Word {
        Fixed(keccak256(&self.envelope()))
    }

    fn envelope(&self) -> Vec<u8> {
        let mut r = Rlp::default();
        let v = u128::from(self.signature.y_parity);
        // The RLP fee fields precede the gas limit. In the MessagePack record
        // they follow it. Legacy folds the chain ID into the parity field.
        macro_rules! fees {
            ($t:expr) => {{
                r.uint($t.chain_id.0);
                r.uint($t.nonce.0);
                r.uint($t.max_priority_fee_per_gas.0);
                r.uint($t.max_fee_per_gas.0);
            }};
        }
        macro_rules! payload {
            ($t:expr, $to:expr) => {{
                r.uint($t.gas.0);
                r.bytes($to.as_ref().map_or(&[][..], |a| a.0.as_slice()));
                r.word(&$t.value);
                r.bytes(&$t.input.0);
            }};
        }
        let (tag, parity) = match &self.transaction {
            Transaction::Legacy(t) => {
                r.uint(t.nonce.0);
                r.uint(t.gas_price.0);
                payload!(t, t.to);
                (
                    0,
                    t.chain_id
                        .map_or(27 + v, |id| 35 + 2 * u128::from(id.0) + v),
                )
            }
            Transaction::Eip2930(t) => {
                r.uint(t.chain_id.0);
                r.uint(t.nonce.0);
                r.uint(t.gas_price.0);
                payload!(t, t.to);
                r.access_list(&t.access_list);
                (1, v)
            }
            Transaction::Eip1559(t) => {
                fees!(t);
                payload!(t, t.to);
                r.access_list(&t.access_list);
                (2, v)
            }
            Transaction::Eip4844(t) => {
                fees!(t);
                payload!(t, Some(t.to));
                r.access_list(&t.access_list);
                r.uint(t.max_fee_per_blob_gas.0);
                r.hashes(&t.blob_versioned_hashes);
                (3, v)
            }
            Transaction::Eip7702(t) => {
                fees!(t);
                payload!(t, Some(t.to));
                r.access_list(&t.access_list);
                r.authorizations(&t.authorization_list);
                (4, v)
            }
        };
        r.uint(parity);
        r.word(&self.signature.r);
        r.word(&self.signature.s);
        let mut encoded = Rlp::default();
        if tag != 0 {
            encoded.0.push(tag);
        }
        encoded.list(r);
        encoded.0
    }
}

impl Withdrawal {
    fn encoded(&self) -> Vec<u8> {
        let mut r = Rlp::default();
        r.uint(self.index.0);
        r.uint(self.validator_index.0);
        r.bytes(&self.address.0);
        r.uint(self.amount.0);
        r.finish()
    }
}

struct Leaf {
    path: Vec<u8>,
    value: Vec<u8>,
}

// RLP-encoded indices form prefix-free keys. Recursion is bounded by the
// longest such key (18 nibbles for u64), independent of the input count.
fn node(leaves: &[Leaf], depth: usize) -> Vec<u8> {
    let first = &leaves[0].path[depth..];
    let last = &leaves[leaves.len() - 1].path[depth..];
    let common = first.iter().zip(last).take_while(|(a, b)| a == b).count();
    let mut r = Rlp::default();
    if common > 0 || leaves.len() == 1 {
        let leaf = leaves.len() == 1;
        let odd = common % 2;
        let mut key = vec![if leaf { 0x20 } else { 0 }];
        if odd == 1 {
            key[0] |= 0x10 | first[0];
        }
        for pair in first[odd..common].chunks_exact(2) {
            key.push((pair[0] << 4) | pair[1]);
        }
        r.bytes(&key);
        if leaf {
            r.bytes(&leaves[0].value);
        } else {
            r.child(&node(leaves, depth + common));
        }
    } else {
        let mut rows = leaves;
        for digit in 0..16 {
            let n = rows.partition_point(|row| row.path[depth] == digit);
            if n > 0 {
                r.child(&node(&rows[..n], depth + 1));
                rows = &rows[n..];
            } else {
                r.bytes(&[]);
            }
        }
        r.bytes(&[]);
    }
    r.finish()
}

fn ordered_root(values: impl Iterator<Item = Vec<u8>>) -> Word {
    let mut leaves: Vec<_> = values
        .enumerate()
        .map(|(i, value)| {
            let mut index = Rlp::default();
            index.uint(i as u64);
            let path = index.0.into_iter().flat_map(|b| [b >> 4, b & 15]).collect();
            Leaf { path, value }
        })
        .collect();
    if leaves.is_empty() {
        return Fixed(keccak256(&[0x80]));
    }
    leaves.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Fixed(keccak256(&node(&leaves, 0)))
}

impl Reth115 {
    /// Wire admission at 0x41d5d90. Receipts and height-key consistency are
    /// outside this function. Genesis overrides both state and withdrawals.
    pub fn is_valid(&self) -> bool {
        let header = &self.header.header;
        let empty = Fixed(keccak256(&[0x80]));
        let genesis = header.number.0 == 0;
        if header.seal_hash() != self.header.hash
            || header.ommers_hash != Fixed(keccak256(&[0xc0]))
            || header.state_root != if genesis { empty } else { Fixed([0; 32]) }
            || header.transactions_root
                != ordered_root(
                    self.body
                        .transactions
                        .iter()
                        .map(SignedTransaction::envelope),
                )
        {
            return false;
        }
        let withdrawals = if genesis {
            Some(empty)
        } else {
            self.body
                .withdrawals
                .as_ref()
                .map(|rows| ordered_root(rows.iter().map(Withdrawal::encoded)))
        };
        header.withdrawals_root == withdrawals
    }
}
