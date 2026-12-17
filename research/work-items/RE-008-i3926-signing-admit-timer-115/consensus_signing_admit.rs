#![allow(dead_code)]
//! RE-008-i3926-signing-admit-timer-115: Independent clean-room Rust reconstruction of
//! four Linux x86-64 node #115 `consensus` signing & admission FDEs (`1,404 B`):
//! - `verify_consensus_sig` (`0x57e8bd0..0x57e8d3a`, `362 B`)
//! - `admit_signed_block_b` (`0x2786870..0x2786a19`, `425 B`)
//! - `admit_signed_peer` (`0x2786720..0x2786861`, `321 B`)
//! - `admit_signed_status` (`0x2786d60..0x2786e88`, `296 B`)
//!
//! Target binary: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

use std::collections::{BTreeMap, VecDeque};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Dual small/large ordered map matching node #115 `L1Map<K, V>` niche layout
/// (`Small` cap in `0..=isize::MAX`; `Large` niche `0x8000_0000_0000_0000`).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// 72-byte secp256k1 recoverable signature (`r`, `s` limbs + recovery byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sig72 {
    pub limbs: [u64; 8],
    pub v: u8,
}

/// 56-byte boxed timeout signing payload body.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TimeoutPayload {
    pub ctx_pair: [u64; 2],
    pub tc_round: u64,
    pub row_round: u64,
    pub addr: [u8; 20],
}

/// 104-byte (`0x68`) quorum certificate ABI view carrying the `L1Map` niche at `+0x00`
/// and validator-set round selector `f40` at `+0x40`.
#[repr(C)]
pub struct QcWithNiche {
    pub map: L1Map<[u8; 20], Sig72>,
    pub _pad: [u8; 0x20],
    pub f40: u64,
    pub _tail: [u8; 0x20],
}

/// 248-byte (`0xf8`) timeout certificate ABI view with `primary_qc` at `+0x00`
/// and optional `extra_qc` at `+0x90` (niche `0x8000_0000_0000_0001`).
#[repr(C)]
pub struct TcWithNiche {
    pub primary_qc: QcWithNiche,
    pub _mid: [u8; 0x28],
    pub extra_qc: Option<QcWithNiche>,
}

/// Block parent certificate (`Qc` or `Tc`), using `L1Map` niche `0x8000_0000_0000_0001`.
pub enum Parent {
    Qc(QcWithNiche),
    Tc(TcWithNiche),
}

impl Drop for Parent {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn drop_parent_stub(p: *mut Parent);
        }
        unsafe {
            drop_parent_stub(self);
        }
    }
}

/// 376-byte (`0x178`) signed block ABI view (`txs` at `+0x00`, `parent` at `+0x18`,
/// `proposer` at `+0x11c`, `sig` at `+0x130`).
#[repr(C)]
pub struct Block {
    pub txs: Vec<[u8; 32]>,
    pub parent: Parent,
    pub _pad: [u8; 12],
    pub proposer: [u8; 20],
    pub sig: Sig72,
}

/// 56-byte peer announcement payload (`f48` round/epoch selector at `+0x00`, signer at `+0x08`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PeerBody {
    pub f48: u64,
    pub addr: [u8; 20],
    pub _rest: [u8; 28],
}

/// 128-byte (`0x80`) signed peer message (`sig` at `+0x00`, `body` at `+0x48`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignedPeer {
    pub sig: Sig72,
    pub body: PeerBody,
}

/// 3-variant tag at `+0x00` of `SignedStatus`, giving `Result<SignedStatus, ConsensusError>`
/// its `Err` niche value `3`.
#[repr(u64)]
pub enum StatusTag {
    A = 0,
    B = 1,
    C = 2,
}

/// 240-byte (`0xf0`) signed status message (`f78` at `+0x78`, `signer` at `+0x90`, `sig` at `+0xa8`).
#[repr(C)]
pub struct SignedStatus {
    pub tag: StatusTag,
    pub _pad0: [u8; 0x70],
    pub f78: u64,
    pub _pad1: [u8; 0x10],
    pub signer: [u8; 20],
    pub _pad2: [u8; 4],
    pub sig: Sig72,
}

impl Drop for SignedStatus {
    #[inline(never)]
    fn drop(&mut self) {
        extern "Rust" {
            fn drop_status_stub(p: *mut SignedStatus);
        }
        unsafe {
            drop_status_stub(self);
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<QcWithNiche>() == 0x68);
    assert!(core::mem::size_of::<TcWithNiche>() == 0xf8);
    assert!(core::mem::size_of::<Parent>() == 0xf8);
    assert!(core::mem::size_of::<Block>() == 0x178);
    assert!(core::mem::size_of::<SignedPeer>() == 0x80);
    assert!(core::mem::size_of::<SignedStatus>() == 0xf0);
};

/// Five-variant consensus signing payload tagged 0..=4 (`Block`, `Vote`, `Timeout`, `Status`, `Peer`).
pub enum SigningPayload<'a> {
    Block(&'a Block),
    Vote(&'a u8),
    Timeout(Box<TimeoutPayload>),
    Status(&'a SignedStatus),
    Peer(&'a PeerBody),
}

/// 46-variant consensus error enum (`Ok` discriminant = `0x2e` = 46; payload size = 72 bytes).
#[repr(u8)]
pub enum ConsensusError {
    E0 = 0,
    InvalidSig = 1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    InvalidTcSig = 9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
    E27,
    E28,
    E29,
    E30,
    E31,
    E32,
    E33,
    E34,
    E35,
    E36,
    E37,
    E38,
    E39,
    E40,
    E41,
    E42,
    E43,
    E44,
    Big([u64; 8]) = 45,
}

/// Thin pointer-to-vtable error wrapper matching `anyhow::Error` drop dispatch (`[rdi][0](rdi)`).
#[repr(transparent)]
pub struct ThinError(core::ptr::NonNull<*const unsafe fn(*mut u8)>);

impl Drop for ThinError {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            let drop_fn = **self.0.as_ptr();
            drop_fn(self.0.as_ptr() as *mut u8);
        }
    }
}

#[inline(never)]
fn bsearch_small(v: &VecDeque<([u8; 20], u64)>, k: &[u8; 20]) -> Result<usize, usize> {
    v.binary_search_by(|(x, _)| x.cmp(k))
}

#[inline(never)]
fn signing_digest_local(payload: &SigningPayload<'_>) -> [u8; 32] {
    std::hint::black_box(payload);
    std::hint::black_box([0u8; 32])
}

extern "Rust" {
    #[link_name = "recover_signer_stub"]
    fn recover_signer_stub(sig: &Sig72, digest: &[u8; 32]) -> Result<[u8; 20], ThinError>;
    #[link_name = "stakes_for_stub"]
    fn stakes_for_stub<'a>(ctx: &'a u8, f40: u64) -> Result<&'a L1Map<[u8; 20], u64>, ConsensusError>;
    #[link_name = "verify_sig_stub"]
    fn verify_sig_stub(
        payload: &SigningPayload<'_>,
        addr: &[u8; 20],
        sig: &Sig72,
        stakes: &L1Map<[u8; 20], u64>,
    ) -> bool;
    #[link_name = "verify_block_rules_stub"]
    fn verify_block_rules_stub(block: &Block, ctx: &u8) -> Result<(), ConsensusError>;
}

trait Signable {
    fn signing_payload(&self) -> SigningPayload<'_>;
    fn signer(&self) -> &[u8; 20];
    fn sig(&self) -> &Sig72;
}

impl Signable for Block {
    fn signing_payload(&self) -> SigningPayload<'_> {
        SigningPayload::Block(self)
    }
    fn signer(&self) -> &[u8; 20] {
        &self.proposer
    }
    fn sig(&self) -> &Sig72 {
        &self.sig
    }
}

impl Signable for SignedPeer {
    fn signing_payload(&self) -> SigningPayload<'_> {
        SigningPayload::Peer(&self.body)
    }
    fn signer(&self) -> &[u8; 20] {
        &self.body.addr
    }
    fn sig(&self) -> &Sig72 {
        &self.sig
    }
}

impl Signable for SignedStatus {
    fn signing_payload(&self) -> SigningPayload<'_> {
        SigningPayload::Status(self)
    }
    fn signer(&self) -> &[u8; 20] {
        &self.signer
    }
    fn sig(&self) -> &Sig72 {
        &self.sig
    }
}

fn verify_signed<T: Signable>(item: &T, stakes: &L1Map<[u8; 20], u64>) -> bool {
    let payload = item.signing_payload();
    unsafe { verify_sig_stub(&payload, item.signer(), item.sig(), stakes) }
}

/// Matches node #115 `0x57e8bd0..0x57e8d3a` (`362 B`): validator stake membership check
/// (dual `L1Map::Small` binary search / `L1Map::Large` B-tree lookup), signing digest,
/// secp256k1 signer recovery, and 20-byte SIMD equality check.
#[no_mangle]
pub fn verify_consensus_sig(
    payload: &SigningPayload<'_>,
    signer: &[u8; 20],
    sig: &Sig72,
    stakes: &L1Map<[u8; 20], u64>,
) -> bool {
    let present = match stakes {
        L1Map::Small(v) => bsearch_small(v, signer).is_ok(),
        L1Map::Large(b) => b.contains_key(signer),
    };
    if !present {
        return false;
    }
    let digest = signing_digest_local(payload);
    match unsafe { recover_signer_stub(sig, &digest) } {
        Ok(recovered) => recovered == *signer,
        Err(_) => false,
    }
}

/// Matches node #115 `0x2786870..0x2786a19` (`425 B`): signed block admission wrapper
/// selecting `Qc` / `Tc::extra_qc` / `Tc::primary_qc`, fetching validator stakes at `qc.f40`,
/// verifying the block signature, and checking block rules before returning `Ok(block)`.
#[no_mangle]
pub fn admit_signed_block_b(block: Block, ctx: &u8) -> Result<Block, ConsensusError> {
    fn inner(block: &Block, ctx: &u8) -> Result<(), ConsensusError> {
        let qc = match &block.parent {
            Parent::Qc(qc) => qc,
            Parent::Tc(tc) => tc.extra_qc.as_ref().unwrap_or(&tc.primary_qc),
        };
        let stakes = unsafe { stakes_for_stub(ctx, qc.f40) }?;
        if !verify_signed(block, stakes) {
            return Err(ConsensusError::InvalidSig);
        }
        unsafe { verify_block_rules_stub(block, ctx) }
    }
    inner(&block, ctx)?;
    Ok(block)
}

/// Matches node #115 `0x2786720..0x2786861` (`321 B`): signed peer admission wrapper.
#[no_mangle]
pub fn admit_signed_peer(peer: SignedPeer, ctx: &u8) -> Result<SignedPeer, ConsensusError> {
    fn inner(peer: &SignedPeer, ctx: &u8) -> Result<(), ConsensusError> {
        let stakes = unsafe { stakes_for_stub(ctx, peer.body.f48) }?;
        if !verify_signed(peer, stakes) {
            return Err(ConsensusError::InvalidSig);
        }
        Ok(())
    }
    inner(&peer, ctx)?;
    Ok(peer)
}

/// Matches node #115 `0x2786d60..0x2786e88` (`296 B`): signed status admission wrapper.
#[no_mangle]
pub fn admit_signed_status(status: SignedStatus, ctx: &u8) -> Result<SignedStatus, ConsensusError> {
    fn inner(status: &SignedStatus, ctx: &u8) -> Result<(), ConsensusError> {
        let stakes = unsafe { stakes_for_stub(ctx, status.f78) }?;
        if !verify_signed(status, stakes) {
            return Err(ConsensusError::InvalidSig);
        }
        Ok(())
    }
    inner(&status, ctx)?;
    Ok(status)
}
