#![forbid(unsafe_code)]
use std::hint::black_box as bb;
#[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_consensus::{proofs, EthereumReceipt, EthereumTxEnvelope, TxEip4844};
use alloy_primitives::B256;
use alloy_trie::{HashBuilder, Nibbles};

type Tx = EthereumTxEnvelope<TxEip4844>;

// The two block roots, each with two users so that they stay functions of their own.
#[inline(never)] pub fn block_a(t: &[Tx], r: &[EthereumReceipt]) -> (B256, B256) {
    (proofs::calculate_transaction_root(t), EthereumReceipt::calculate_receipt_root_no_memo(r))
}
#[inline(never)] pub fn block_b(t: &[Tx], r: &[EthereumReceipt]) -> (B256, B256) {
    (proofs::calculate_transaction_root(&t[1..]), EthereumReceipt::calculate_receipt_root_no_memo(&r[1..]))
}

fn main() {
    let n = bb(std::env::args().count());
    let t: Vec<Tx> = bb(Vec::new());
    let r: Vec<EthereumReceipt> = bb(Vec::new());
    println!("{:?} {:?}", block_a(&t, &r), block_b(&t, &r));
    // with_updates keeps the stored-branch path of HashBuilder::update reachable.
    let mut hb = HashBuilder::default().with_updates(n > 3);
    hb.add_leaf(Nibbles::unpack(bb(B256::ZERO)), &bb([1u8, 2]));
    println!("{:?}", hb.root());
    let (_, updates) = hb.split();
    for b in updates.into_values() { println!("{}", trie_dep::drop_branch(bb(b))); }
    // Vec::reserve users of other element layouts, so that its cold path keeps the layout arguments.
    let mut a: Vec<u64> = bb(Vec::new()); a.reserve(bb(n)); a.push(n as u64);
    let mut c: Vec<u32> = bb(Vec::new()); c.reserve(bb(n)); c.push(n as u32);
    println!("{} {} {}", bb(a).len(), bb(c).len(), company::all(n));
}

// Unrelated users of the generic std and hashbrown helpers. They only set the unit sizes.
mod company {
    use std::{collections::HashMap, hint::black_box as bb};
    #[inline(never)] fn m0(n: usize) -> usize {
        let mut m: HashMap<[u16; 1], [u8; 1]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 1]), bb([i as u8; 1])); }
        m.len()
    }
    #[inline(never)] fn v0(n: usize) -> usize {
        let a: Vec<[u16; 1]> = bb(0..n).map(|i| bb([i as u16; 1])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 1]); b.len()
    }
    #[inline(never)] fn m1(n: usize) -> usize {
        let mut m: HashMap<[u16; 2], [u8; 8]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 2]), bb([i as u8; 8])); }
        m.len()
    }
    #[inline(never)] fn v1(n: usize) -> usize {
        let a: Vec<[u16; 2]> = bb(0..n).map(|i| bb([i as u16; 2])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 2]); b.len()
    }
    #[inline(never)] fn m2(n: usize) -> usize {
        let mut m: HashMap<[u16; 3], [u8; 15]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 3]), bb([i as u8; 15])); }
        m.len()
    }
    #[inline(never)] fn v2(n: usize) -> usize {
        let a: Vec<[u16; 3]> = bb(0..n).map(|i| bb([i as u16; 3])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 3]); b.len()
    }
    #[inline(never)] fn m3(n: usize) -> usize {
        let mut m: HashMap<[u16; 4], [u8; 22]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 4]), bb([i as u8; 22])); }
        m.len()
    }
    #[inline(never)] fn v3(n: usize) -> usize {
        let a: Vec<[u16; 4]> = bb(0..n).map(|i| bb([i as u16; 4])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 4]); b.len()
    }
    #[inline(never)] fn m4(n: usize) -> usize {
        let mut m: HashMap<[u16; 5], [u8; 29]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 5]), bb([i as u8; 29])); }
        m.len()
    }
    #[inline(never)] fn v4(n: usize) -> usize {
        let a: Vec<[u16; 5]> = bb(0..n).map(|i| bb([i as u16; 5])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 5]); b.len()
    }
    #[inline(never)] fn m5(n: usize) -> usize {
        let mut m: HashMap<[u16; 6], [u8; 36]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 6]), bb([i as u8; 36])); }
        m.len()
    }
    #[inline(never)] fn v5(n: usize) -> usize {
        let a: Vec<[u16; 6]> = bb(0..n).map(|i| bb([i as u16; 6])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 6]); b.len()
    }
    #[inline(never)] fn m6(n: usize) -> usize {
        let mut m: HashMap<[u16; 7], [u8; 3]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 7]), bb([i as u8; 3])); }
        m.len()
    }
    #[inline(never)] fn v6(n: usize) -> usize {
        let a: Vec<[u16; 7]> = bb(0..n).map(|i| bb([i as u16; 7])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 7]); b.len()
    }
    #[inline(never)] fn m7(n: usize) -> usize {
        let mut m: HashMap<[u16; 8], [u8; 10]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 8]), bb([i as u8; 10])); }
        m.len()
    }
    #[inline(never)] fn v7(n: usize) -> usize {
        let a: Vec<[u16; 8]> = bb(0..n).map(|i| bb([i as u16; 8])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 8]); b.len()
    }
    #[inline(never)] fn m8(n: usize) -> usize {
        let mut m: HashMap<[u16; 9], [u8; 17]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 9]), bb([i as u8; 17])); }
        m.len()
    }
    #[inline(never)] fn v8(n: usize) -> usize {
        let a: Vec<[u16; 9]> = bb(0..n).map(|i| bb([i as u16; 9])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 9]); b.len()
    }
    #[inline(never)] fn m9(n: usize) -> usize {
        let mut m: HashMap<[u16; 10], [u8; 24]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 10]), bb([i as u8; 24])); }
        m.len()
    }
    #[inline(never)] fn v9(n: usize) -> usize {
        let a: Vec<[u16; 10]> = bb(0..n).map(|i| bb([i as u16; 10])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 10]); b.len()
    }
    #[inline(never)] fn m10(n: usize) -> usize {
        let mut m: HashMap<[u16; 11], [u8; 31]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 11]), bb([i as u8; 31])); }
        m.len()
    }
    #[inline(never)] fn v10(n: usize) -> usize {
        let a: Vec<[u16; 11]> = bb(0..n).map(|i| bb([i as u16; 11])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 11]); b.len()
    }
    #[inline(never)] fn m11(n: usize) -> usize {
        let mut m: HashMap<[u16; 12], [u8; 38]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 12]), bb([i as u8; 38])); }
        m.len()
    }
    #[inline(never)] fn v11(n: usize) -> usize {
        let a: Vec<[u16; 12]> = bb(0..n).map(|i| bb([i as u16; 12])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 12]); b.len()
    }
    #[inline(never)] fn m12(n: usize) -> usize {
        let mut m: HashMap<[u16; 13], [u8; 5]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 13]), bb([i as u8; 5])); }
        m.len()
    }
    #[inline(never)] fn v12(n: usize) -> usize {
        let a: Vec<[u16; 13]> = bb(0..n).map(|i| bb([i as u16; 13])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 13]); b.len()
    }
    #[inline(never)] fn m13(n: usize) -> usize {
        let mut m: HashMap<[u16; 14], [u8; 12]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 14]), bb([i as u8; 12])); }
        m.len()
    }
    #[inline(never)] fn v13(n: usize) -> usize {
        let a: Vec<[u16; 14]> = bb(0..n).map(|i| bb([i as u16; 14])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 14]); b.len()
    }
    #[inline(never)] fn m14(n: usize) -> usize {
        let mut m: HashMap<[u16; 15], [u8; 19]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 15]), bb([i as u8; 19])); }
        m.len()
    }
    #[inline(never)] fn v14(n: usize) -> usize {
        let a: Vec<[u16; 15]> = bb(0..n).map(|i| bb([i as u16; 15])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 15]); b.len()
    }
    #[inline(never)] fn m15(n: usize) -> usize {
        let mut m: HashMap<[u16; 16], [u8; 26]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 16]), bb([i as u8; 26])); }
        m.len()
    }
    #[inline(never)] fn v15(n: usize) -> usize {
        let a: Vec<[u16; 16]> = bb(0..n).map(|i| bb([i as u16; 16])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 16]); b.len()
    }
    #[inline(never)] fn m16(n: usize) -> usize {
        let mut m: HashMap<[u16; 17], [u8; 33]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 17]), bb([i as u8; 33])); }
        m.len()
    }
    #[inline(never)] fn v16(n: usize) -> usize {
        let a: Vec<[u16; 17]> = bb(0..n).map(|i| bb([i as u16; 17])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 17]); b.len()
    }
    #[inline(never)] fn m17(n: usize) -> usize {
        let mut m: HashMap<[u16; 18], [u8; 40]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 18]), bb([i as u8; 40])); }
        m.len()
    }
    #[inline(never)] fn v17(n: usize) -> usize {
        let a: Vec<[u16; 18]> = bb(0..n).map(|i| bb([i as u16; 18])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 18]); b.len()
    }
    #[inline(never)] fn m18(n: usize) -> usize {
        let mut m: HashMap<[u16; 19], [u8; 7]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 19]), bb([i as u8; 7])); }
        m.len()
    }
    #[inline(never)] fn v18(n: usize) -> usize {
        let a: Vec<[u16; 19]> = bb(0..n).map(|i| bb([i as u16; 19])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 19]); b.len()
    }
    #[inline(never)] fn m19(n: usize) -> usize {
        let mut m: HashMap<[u16; 20], [u8; 14]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 20]), bb([i as u8; 14])); }
        m.len()
    }
    #[inline(never)] fn v19(n: usize) -> usize {
        let a: Vec<[u16; 20]> = bb(0..n).map(|i| bb([i as u16; 20])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 20]); b.len()
    }
    #[inline(never)] fn m20(n: usize) -> usize {
        let mut m: HashMap<[u16; 21], [u8; 21]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 21]), bb([i as u8; 21])); }
        m.len()
    }
    #[inline(never)] fn v20(n: usize) -> usize {
        let a: Vec<[u16; 21]> = bb(0..n).map(|i| bb([i as u16; 21])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 21]); b.len()
    }
    #[inline(never)] fn m21(n: usize) -> usize {
        let mut m: HashMap<[u16; 22], [u8; 28]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 22]), bb([i as u8; 28])); }
        m.len()
    }
    #[inline(never)] fn v21(n: usize) -> usize {
        let a: Vec<[u16; 22]> = bb(0..n).map(|i| bb([i as u16; 22])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 22]); b.len()
    }
    #[inline(never)] fn m22(n: usize) -> usize {
        let mut m: HashMap<[u16; 23], [u8; 35]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 23]), bb([i as u8; 35])); }
        m.len()
    }
    #[inline(never)] fn v22(n: usize) -> usize {
        let a: Vec<[u16; 23]> = bb(0..n).map(|i| bb([i as u16; 23])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 23]); b.len()
    }
    #[inline(never)] fn m23(n: usize) -> usize {
        let mut m: HashMap<[u16; 24], [u8; 2]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 24]), bb([i as u8; 2])); }
        m.len()
    }
    #[inline(never)] fn v23(n: usize) -> usize {
        let a: Vec<[u16; 24]> = bb(0..n).map(|i| bb([i as u16; 24])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 24]); b.len()
    }
    #[inline(never)] fn m24(n: usize) -> usize {
        let mut m: HashMap<[u16; 25], [u8; 9]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 25]), bb([i as u8; 9])); }
        m.len()
    }
    #[inline(never)] fn v24(n: usize) -> usize {
        let a: Vec<[u16; 25]> = bb(0..n).map(|i| bb([i as u16; 25])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 25]); b.len()
    }
    #[inline(never)] fn m25(n: usize) -> usize {
        let mut m: HashMap<[u16; 26], [u8; 16]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 26]), bb([i as u8; 16])); }
        m.len()
    }
    #[inline(never)] fn v25(n: usize) -> usize {
        let a: Vec<[u16; 26]> = bb(0..n).map(|i| bb([i as u16; 26])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 26]); b.len()
    }
    #[inline(never)] fn m26(n: usize) -> usize {
        let mut m: HashMap<[u16; 27], [u8; 23]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 27]), bb([i as u8; 23])); }
        m.len()
    }
    #[inline(never)] fn v26(n: usize) -> usize {
        let a: Vec<[u16; 27]> = bb(0..n).map(|i| bb([i as u16; 27])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 27]); b.len()
    }
    #[inline(never)] fn m27(n: usize) -> usize {
        let mut m: HashMap<[u16; 28], [u8; 30]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 28]), bb([i as u8; 30])); }
        m.len()
    }
    #[inline(never)] fn v27(n: usize) -> usize {
        let a: Vec<[u16; 28]> = bb(0..n).map(|i| bb([i as u16; 28])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 28]); b.len()
    }
    #[inline(never)] fn m28(n: usize) -> usize {
        let mut m: HashMap<[u16; 29], [u8; 37]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 29]), bb([i as u8; 37])); }
        m.len()
    }
    #[inline(never)] fn v28(n: usize) -> usize {
        let a: Vec<[u16; 29]> = bb(0..n).map(|i| bb([i as u16; 29])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 29]); b.len()
    }
    #[inline(never)] fn m29(n: usize) -> usize {
        let mut m: HashMap<[u16; 30], [u8; 4]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 30]), bb([i as u8; 4])); }
        m.len()
    }
    #[inline(never)] fn v29(n: usize) -> usize {
        let a: Vec<[u16; 30]> = bb(0..n).map(|i| bb([i as u16; 30])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 30]); b.len()
    }
    #[inline(never)] fn m30(n: usize) -> usize {
        let mut m: HashMap<[u16; 31], [u8; 11]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 31]), bb([i as u8; 11])); }
        m.len()
    }
    #[inline(never)] fn v30(n: usize) -> usize {
        let a: Vec<[u16; 31]> = bb(0..n).map(|i| bb([i as u16; 31])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 31]); b.len()
    }
    #[inline(never)] fn m31(n: usize) -> usize {
        let mut m: HashMap<[u16; 1], [u8; 26]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 1]), bb([i as u8; 26])); }
        m.len()
    }
    #[inline(never)] fn v31(n: usize) -> usize {
        let a: Vec<[u16; 32]> = bb(0..n).map(|i| bb([i as u16; 32])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 32]); b.len()
    }
    #[inline(never)] fn m32(n: usize) -> usize {
        let mut m: HashMap<[u16; 2], [u8; 33]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 2]), bb([i as u8; 33])); }
        m.len()
    }
    #[inline(never)] fn v32(n: usize) -> usize {
        let a: Vec<[u16; 33]> = bb(0..n).map(|i| bb([i as u16; 33])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 33]); b.len()
    }
    #[inline(never)] fn m33(n: usize) -> usize {
        let mut m: HashMap<[u16; 3], [u8; 40]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 3]), bb([i as u8; 40])); }
        m.len()
    }
    #[inline(never)] fn v33(n: usize) -> usize {
        let a: Vec<[u16; 34]> = bb(0..n).map(|i| bb([i as u16; 34])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 34]); b.len()
    }
    #[inline(never)] fn m34(n: usize) -> usize {
        let mut m: HashMap<[u16; 4], [u8; 47]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 4]), bb([i as u8; 47])); }
        m.len()
    }
    #[inline(never)] fn v34(n: usize) -> usize {
        let a: Vec<[u16; 35]> = bb(0..n).map(|i| bb([i as u16; 35])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 35]); b.len()
    }
    #[inline(never)] fn m35(n: usize) -> usize {
        let mut m: HashMap<[u16; 5], [u8; 14]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 5]), bb([i as u8; 14])); }
        m.len()
    }
    #[inline(never)] fn v35(n: usize) -> usize {
        let a: Vec<[u16; 36]> = bb(0..n).map(|i| bb([i as u16; 36])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 36]); b.len()
    }
    #[inline(never)] fn m36(n: usize) -> usize {
        let mut m: HashMap<[u16; 6], [u8; 21]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 6]), bb([i as u8; 21])); }
        m.len()
    }
    #[inline(never)] fn v36(n: usize) -> usize {
        let a: Vec<[u16; 37]> = bb(0..n).map(|i| bb([i as u16; 37])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 37]); b.len()
    }
    #[inline(never)] fn m37(n: usize) -> usize {
        let mut m: HashMap<[u16; 7], [u8; 28]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 7]), bb([i as u8; 28])); }
        m.len()
    }
    #[inline(never)] fn v37(n: usize) -> usize {
        let a: Vec<[u16; 38]> = bb(0..n).map(|i| bb([i as u16; 38])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 38]); b.len()
    }
    #[inline(never)] fn m38(n: usize) -> usize {
        let mut m: HashMap<[u16; 8], [u8; 35]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 8]), bb([i as u8; 35])); }
        m.len()
    }
    #[inline(never)] fn v38(n: usize) -> usize {
        let a: Vec<[u16; 39]> = bb(0..n).map(|i| bb([i as u16; 39])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 39]); b.len()
    }
    #[inline(never)] fn m39(n: usize) -> usize {
        let mut m: HashMap<[u16; 9], [u8; 42]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 9]), bb([i as u8; 42])); }
        m.len()
    }
    #[inline(never)] fn v39(n: usize) -> usize {
        let a: Vec<[u16; 40]> = bb(0..n).map(|i| bb([i as u16; 40])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 40]); b.len()
    }
    #[inline(never)] fn m40(n: usize) -> usize {
        let mut m: HashMap<[u16; 10], [u8; 9]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 10]), bb([i as u8; 9])); }
        m.len()
    }
    #[inline(never)] fn v40(n: usize) -> usize {
        let a: Vec<[u16; 41]> = bb(0..n).map(|i| bb([i as u16; 41])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 41]); b.len()
    }
    #[inline(never)] fn m41(n: usize) -> usize {
        let mut m: HashMap<[u16; 11], [u8; 16]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 11]), bb([i as u8; 16])); }
        m.len()
    }
    #[inline(never)] fn v41(n: usize) -> usize {
        let a: Vec<[u16; 42]> = bb(0..n).map(|i| bb([i as u16; 42])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 42]); b.len()
    }
    #[inline(never)] fn m42(n: usize) -> usize {
        let mut m: HashMap<[u16; 12], [u8; 23]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 12]), bb([i as u8; 23])); }
        m.len()
    }
    #[inline(never)] fn v42(n: usize) -> usize {
        let a: Vec<[u16; 43]> = bb(0..n).map(|i| bb([i as u16; 43])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 43]); b.len()
    }
    #[inline(never)] fn m43(n: usize) -> usize {
        let mut m: HashMap<[u16; 13], [u8; 30]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 13]), bb([i as u8; 30])); }
        m.len()
    }
    #[inline(never)] fn v43(n: usize) -> usize {
        let a: Vec<[u16; 44]> = bb(0..n).map(|i| bb([i as u16; 44])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 44]); b.len()
    }
    #[inline(never)] fn m44(n: usize) -> usize {
        let mut m: HashMap<[u16; 14], [u8; 37]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 14]), bb([i as u8; 37])); }
        m.len()
    }
    #[inline(never)] fn v44(n: usize) -> usize {
        let a: Vec<[u16; 45]> = bb(0..n).map(|i| bb([i as u16; 45])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 45]); b.len()
    }
    #[inline(never)] fn m45(n: usize) -> usize {
        let mut m: HashMap<[u16; 15], [u8; 44]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 15]), bb([i as u8; 44])); }
        m.len()
    }
    #[inline(never)] fn v45(n: usize) -> usize {
        let a: Vec<[u16; 46]> = bb(0..n).map(|i| bb([i as u16; 46])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 46]); b.len()
    }
    #[inline(never)] fn m46(n: usize) -> usize {
        let mut m: HashMap<[u16; 16], [u8; 11]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 16]), bb([i as u8; 11])); }
        m.len()
    }
    #[inline(never)] fn v46(n: usize) -> usize {
        let a: Vec<[u16; 47]> = bb(0..n).map(|i| bb([i as u16; 47])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 47]); b.len()
    }
    #[inline(never)] fn m47(n: usize) -> usize {
        let mut m: HashMap<[u16; 17], [u8; 18]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 17]), bb([i as u8; 18])); }
        m.len()
    }
    #[inline(never)] fn v47(n: usize) -> usize {
        let a: Vec<[u16; 48]> = bb(0..n).map(|i| bb([i as u16; 48])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 48]); b.len()
    }
    #[inline(never)] fn m48(n: usize) -> usize {
        let mut m: HashMap<[u16; 18], [u8; 25]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 18]), bb([i as u8; 25])); }
        m.len()
    }
    #[inline(never)] fn v48(n: usize) -> usize {
        let a: Vec<[u16; 49]> = bb(0..n).map(|i| bb([i as u16; 49])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 49]); b.len()
    }
    #[inline(never)] fn m49(n: usize) -> usize {
        let mut m: HashMap<[u16; 19], [u8; 32]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 19]), bb([i as u8; 32])); }
        m.len()
    }
    #[inline(never)] fn v49(n: usize) -> usize {
        let a: Vec<[u16; 50]> = bb(0..n).map(|i| bb([i as u16; 50])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 50]); b.len()
    }
    #[inline(never)] fn m50(n: usize) -> usize {
        let mut m: HashMap<[u16; 20], [u8; 39]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 20]), bb([i as u8; 39])); }
        m.len()
    }
    #[inline(never)] fn v50(n: usize) -> usize {
        let a: Vec<[u16; 51]> = bb(0..n).map(|i| bb([i as u16; 51])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 51]); b.len()
    }
    #[inline(never)] fn m51(n: usize) -> usize {
        let mut m: HashMap<[u16; 21], [u8; 46]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 21]), bb([i as u8; 46])); }
        m.len()
    }
    #[inline(never)] fn v51(n: usize) -> usize {
        let a: Vec<[u16; 52]> = bb(0..n).map(|i| bb([i as u16; 52])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 52]); b.len()
    }
    #[inline(never)] fn m52(n: usize) -> usize {
        let mut m: HashMap<[u16; 22], [u8; 13]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 22]), bb([i as u8; 13])); }
        m.len()
    }
    #[inline(never)] fn v52(n: usize) -> usize {
        let a: Vec<[u16; 53]> = bb(0..n).map(|i| bb([i as u16; 53])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 53]); b.len()
    }
    #[inline(never)] fn m53(n: usize) -> usize {
        let mut m: HashMap<[u16; 23], [u8; 20]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 23]), bb([i as u8; 20])); }
        m.len()
    }
    #[inline(never)] fn v53(n: usize) -> usize {
        let a: Vec<[u16; 54]> = bb(0..n).map(|i| bb([i as u16; 54])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 54]); b.len()
    }
    #[inline(never)] fn m54(n: usize) -> usize {
        let mut m: HashMap<[u16; 24], [u8; 27]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 24]), bb([i as u8; 27])); }
        m.len()
    }
    #[inline(never)] fn v54(n: usize) -> usize {
        let a: Vec<[u16; 55]> = bb(0..n).map(|i| bb([i as u16; 55])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 55]); b.len()
    }
    #[inline(never)] fn m55(n: usize) -> usize {
        let mut m: HashMap<[u16; 25], [u8; 34]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 25]), bb([i as u8; 34])); }
        m.len()
    }
    #[inline(never)] fn v55(n: usize) -> usize {
        let a: Vec<[u16; 56]> = bb(0..n).map(|i| bb([i as u16; 56])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 56]); b.len()
    }
    #[inline(never)] fn m56(n: usize) -> usize {
        let mut m: HashMap<[u16; 26], [u8; 41]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 26]), bb([i as u8; 41])); }
        m.len()
    }
    #[inline(never)] fn v56(n: usize) -> usize {
        let a: Vec<[u16; 57]> = bb(0..n).map(|i| bb([i as u16; 57])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 57]); b.len()
    }
    #[inline(never)] fn m57(n: usize) -> usize {
        let mut m: HashMap<[u16; 27], [u8; 48]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 27]), bb([i as u8; 48])); }
        m.len()
    }
    #[inline(never)] fn v57(n: usize) -> usize {
        let a: Vec<[u16; 58]> = bb(0..n).map(|i| bb([i as u16; 58])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 58]); b.len()
    }
    #[inline(never)] fn m58(n: usize) -> usize {
        let mut m: HashMap<[u16; 28], [u8; 15]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 28]), bb([i as u8; 15])); }
        m.len()
    }
    #[inline(never)] fn v58(n: usize) -> usize {
        let a: Vec<[u16; 59]> = bb(0..n).map(|i| bb([i as u16; 59])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 59]); b.len()
    }
    #[inline(never)] fn m59(n: usize) -> usize {
        let mut m: HashMap<[u16; 29], [u8; 22]> = HashMap::new();
        for i in 0..n { m.insert(bb([i as u16; 29]), bb([i as u8; 22])); }
        m.len()
    }
    #[inline(never)] fn v59(n: usize) -> usize {
        let a: Vec<[u16; 60]> = bb(0..n).map(|i| bb([i as u16; 60])).collect();
        let mut b = bb(&a).clone();
        b.reserve(bb(n)); b.extend_from_slice(&a); b.push([1; 60]); b.len()
    }
    pub fn all(n: usize) -> usize {
        m0(n) + v0(n) + m1(n) + v1(n) + m2(n) + v2(n) + m3(n) + v3(n) + m4(n) + v4(n) + m5(n) + v5(n) + m6(n) + v6(n) + m7(n) + v7(n) + m8(n) + v8(n) + m9(n) + v9(n) + m10(n) + v10(n) + m11(n) + v11(n) + m12(n) + v12(n) + m13(n) + v13(n) + m14(n) + v14(n) + m15(n) + v15(n) + m16(n) + v16(n) + m17(n) + v17(n) + m18(n) + v18(n) + m19(n) + v19(n) + m20(n) + v20(n) + m21(n) + v21(n) + m22(n) + v22(n) + m23(n) + v23(n) + m24(n) + v24(n) + m25(n) + v25(n) + m26(n) + v26(n) + m27(n) + v27(n) + m28(n) + v28(n) + m29(n) + v29(n) + m30(n) + v30(n) + m31(n) + v31(n) + m32(n) + v32(n) + m33(n) + v33(n) + m34(n) + v34(n) + m35(n) + v35(n) + m36(n) + v36(n) + m37(n) + v37(n) + m38(n) + v38(n) + m39(n) + v39(n) + m40(n) + v40(n) + m41(n) + v41(n) + m42(n) + v42(n) + m43(n) + v43(n) + m44(n) + v44(n) + m45(n) + v45(n) + m46(n) + v46(n) + m47(n) + v47(n) + m48(n) + v48(n) + m49(n) + v49(n) + m50(n) + v50(n) + m51(n) + v51(n) + m52(n) + v52(n) + m53(n) + v53(n) + m54(n) + v54(n) + m55(n) + v55(n) + m56(n) + v56(n) + m57(n) + v57(n) + m58(n) + v58(n) + m59(n) + v59(n)
    }
}
