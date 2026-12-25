//! Project-authored probe (MIT) for node #115 0x22f52b0: <&Option<BTreeSet<Stage>> as Debug>::fmt.
//! Stage and Holder are stand-in names; the six variant names are the strings #115 prints.
use std::collections::BTreeSet;
use std::fmt;
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage { CertifiedTwoChain, CommitTx, CommitBlock, VoteTx, VoteBlock, Propose }
pub struct Capped<'a, 'b> { pub inner: &'a mut fmt::Formatter<'b>, pub left: usize }
impl<'a, 'b> fmt::Write for Capped<'a, 'b> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.left { self.left = 0; return Err(fmt::Error); }
        self.left -= s.len();
        self.inner.write_str(s)
    }
}
#[inline(never)]
pub fn capped<T: fmt::Debug>(v: &T, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut w = Capped { inner: f, left: 10000 };
    match fmt::write(&mut w, format_args!("{:?}", v)) {
        Ok(()) => Ok(()),
        Err(_) if w.left == 0 => w.inner.write_str(".....") ,
        Err(e) => Err(e),
    }
}
pub struct Holder { pub stages: Option<BTreeSet<Stage>> }
impl fmt::Debug for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { capped(&self.stages, f) }
}
fn main() {
    let mut s = std::collections::BTreeSet::new();
    s.insert(Stage::CommitTx);
    let h = Holder { stages: std::hint::black_box(Some(s)) };
    println!("{:?}", h);
}
