//! Independently authored Rust reconstruction of node #115 consensus
//! next-block validation (`0x4fae100..0x4fae2e6`, 486 B). MIT.
use rules::*;
use std::hint::black_box;
use std::sync::LazyLock;

#[inline(never)]
fn init_lazy() -> [u8; 24] {
    black_box([0u8; 24])
}

static LAZY_FLAG: LazyLock<[u8; 24]> = LazyLock::new(init_lazy);

pub trait HighQc {
    fn high_qc(&self) -> &Qc;
}
impl HighQc for Parent {
    fn high_qc(&self) -> &Qc {
        match self {
            Parent::Qc(qc) => qc,
            Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc),
        }
    }
}

trait BlockExt {
    fn parent_round(&self) -> u64;
    fn round(&self) -> u64;
}
impl BlockExt for Block {
    fn parent_round(&self) -> u64 {
        match &self.parent {
            Parent::Qc(qc) => qc.word30,
            Parent::Tc { tc, .. } => tc.round,
        }
    }
    fn round(&self) -> u64 {
        self.parent_round().saturating_add(1)
    }
}

#[inline(never)]
pub fn check_block(signed: &Signed<Block>, validators: &Validators) -> Result<(), Error> {
    black_box((signed, validators));
    assert!(black_box(true));
    Err(Error::V04)
}

#[inline(never)]
pub fn qc_validate(qc: &Qc, validators: &Validators) -> Result<(), Error> {
    black_box((qc, validators));
    assert!(black_box(true));
    Err(Error::V04)
}

#[inline(never)]
pub fn digest(payload: &Payload) -> Digest {
    black_box(payload);
    assert!(black_box(true));
    [0u8; 32]
}

pub struct NextBlock {
    pub signed: Signed<Block>,
    pub qc: Qc,
}

#[inline(never)]
fn validate_next_4fae100(
    next: &NextBlock,
    expected_parent: &Digest,
    caller_round: u64,
    validators: &Validators,
) -> Result<(), Error> {
    check_block(&next.signed, validators)?;
    qc_validate(&next.qc, validators)?;
    if *expected_parent != next.signed.body.parent.high_qc().digest {
        return Err(Error::V1d);
    }
    if digest(&Payload::Block(&next.signed.body)) != next.qc.digest {
        let _ = &*LAZY_FLAG;
        let _ = digest(&Payload::Block(&next.signed.body));
        return Err(Error::V1e);
    }
    if next.signed.body.round() != caller_round.saturating_add(1) {
        return Err(Error::V1f);
    }
    Ok(())
}

#[inline(never)]
pub fn caller_stub(next: &NextBlock, expected: &Digest, round: u64, validators: &Validators) -> Result<(), Error> {
    validate_next_4fae100(next, expected, round, validators)
}

fn main() {
    black_box(caller_stub as fn(_, _, _, _) -> _);
}
