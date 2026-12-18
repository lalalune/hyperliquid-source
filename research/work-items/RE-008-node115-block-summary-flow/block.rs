// MIT. Partial native views, not serialization layouts.
#[repr(C)]
pub struct Attestation {
    round: u64,
    opaque: [u64; 9],
}
#[repr(C)]
pub struct Summary {
    validator_to_attested_round: L1Map<Address, u64>,
    round: u64,
    high_qc_round: u64,
    hardfork: (u64, u64),
}

pub fn project(c: &Tc) -> Summary {
    Summary {
        round: c.round,
        high_qc_round: c.high_qc.round,
        hardfork: c.high_qc.hardfork,
        validator_to_attested_round: build(
            c.attestations
                .iter()
                .map(|(key, value)| (*key, value.round))
                .collect(),
        ),
    }
}
#[derive(Clone, Copy)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
type Digest = [u64; 4];
pub struct Qc {
    hardfork: (u64, u64),
    round: u64,
    parent: u64,
    committed: u64,
    block_hash: Digest,
    signatures: L1Map<Address, Signature>,
}
pub struct Tc {
    round: u64,
    high_qc: Qc,
    attestations: L1Map<Address, Attestation>,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}
#[repr(C)]
pub struct Block {
    transactions: Vec<Digest>,
    parent: Parent,
    time: (std::num::NonZeroU32, u32, u32),
    proposer: Address,
}
pub struct QcView {
    hardfork: (u64, u64),
    round: u64,
    parent: u64,
    committed: u64,
    block_hash: Digest,
    signers: Vec<Address>,
}
impl Qc {
    #[inline(always)]
    fn view(&self) -> QcView {
        QcView {
            hardfork: self.hardfork,
            round: self.round,
            parent: self.parent,
            committed: self.committed,
            block_hash: self.block_hash,
            signers: self.signatures.keys().cloned().collect(),
        }
    }
}
pub struct BlockView<'a> {
    proposer: Address,
    round: u64,
    tx_hashes: &'a [Digest],
    time: (std::num::NonZeroU32, u32, u32),
    qc: QcView,
    tc: Option<Summary>,
    hash: Digest,
}
pub enum Payload<'a> {
    Block(&'a Block),
    Other(&'a u64),
}
#[inline(never)]
pub fn digest(p: &Payload) -> Digest {
    black_box(p);
    black_box([0; 4])
}
#[inline(never)]
pub fn concise(b: &Block) -> BlockView<'_> {
    let hash = digest(&Payload::Block(b));
    let round = match &b.parent {
        Parent::Qc(q) => q.round,
        Parent::Tc { tc, .. } => tc.round,
    }
    .saturating_add(1);
    let tx_hashes = b.transactions.as_slice();
    let (qc, timeout) = views(&b.parent);
    BlockView {
        proposer: b.proposer,
        round,
        tx_hashes,
        time: b.time,
        qc,
        tc: timeout,
        hash,
    }
}
pub fn views(p: &Parent) -> (QcView, Option<Summary>) {
    let qc;
    let timeout;
    match p {
        Parent::Qc(q) => {
            qc = q.view();
            timeout = None;
        }
        Parent::Tc { tc, extra } => {
            qc = extra.as_ref().unwrap_or(&tc.high_qc).view();
            timeout = Some(project(tc));
        }
    };
    (qc, timeout)
}
const _: () = {
    assert!(std::mem::offset_of!(BlockView, hash) == 184);
    assert!(std::mem::offset_of!(BlockView, time) == 216);
    assert!(std::mem::offset_of!(QcView, signers) == 0);
    assert!(std::mem::offset_of!(BlockView, round) == 176);
    assert!(size_of::<Block>() == 304);
    assert!(size_of::<BlockView>() == 248);
    assert!(std::mem::offset_of!(Qc, round) == 48);
};
