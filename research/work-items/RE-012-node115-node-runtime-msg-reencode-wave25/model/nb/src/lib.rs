use std::hint::black_box;
use std::sync::Arc;
use up::Enc;

pub struct Big(pub [u64; 107]);
pub struct Plain(pub Vec<u64>);
pub struct RowC(pub [u64; 4]);

impl Drop for Big {
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
impl Drop for Plain {
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
impl Drop for RowC {
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

pub enum Msg {
    Plain(Arc<Plain>),
    Full(Arc<Big>, Option<Arc<Vec<RowC>>>),
}

impl Enc for Msg {
    fn enc(&self, out: &mut Vec<u8>) {
        match self {
            Msg::Plain(p) => out.extend_from_slice(&(p.0.len() as u64).to_le_bytes()),
            Msg::Full(b, r) => {
                out.push(b.0[0] as u8);
                out.push(r.is_some() as u8);
            }
        }
    }
}

/// Inlined at both encode sites (0x4fba210 and the caller 0x5a63100): the ArcInner {1, 1, bytes}
/// is built on the stack and moved into the 40-byte allocation.
fn frame<E: Enc>(value: &E) -> Arc<Vec<u8>> {
    Arc::new(up::encode(value, false, 0))
}

pub fn encode_msg(m: &Msg) -> Arc<Vec<u8>> {
    frame(m)
}

/// 0x4fba210: re-encode the message with its optional second Arc cleared.
pub fn strip(m: &Msg) -> Option<Arc<Vec<u8>>> {
    match m {
        Msg::Full(big, _) => Some(frame(&Msg::Full(big.clone(), None))),
        Msg::Plain(_) => None,
    }
}
