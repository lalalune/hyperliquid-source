//! Length-checked selectors called by the #115 switch at 0x2bdb5b0.
//! Error 0x158 retains the address of the first invalid header.
//! These inputs have already been decoded. String bounds count UTF-8 bytes.
use crate::dispatch::Rows;
use std::slice::Iter;

pub const LENGTH_ERROR: u16 = 0x158;

#[derive(Debug)]
pub struct TooLong<'a, T>(pub &'a T);

/// Rows observed at the two cancel selectors, before asset resolution.
#[repr(C)]
pub struct Cancel {
    pub prefix: [u8; 8],
    pub asset: u32,
    pub tail: [u8; 4],
}

#[repr(C)]
pub struct CancelByCloid {
    pub prefix: [u8; 16],
    pub asset: u32,
}

/// Only the common prefix of SendAsset and AgentSendAsset is needed here.
/// The first string header is 0x18 bytes from the payload, 0x20 from the tag.
#[repr(C)]
pub struct TransferFields {
    pub prefix: [u64; 3],
    pub from: String,
    pub to: String,
    pub token: String,
}

// A capped length reaches the first rejected value. This formulation keeps
// the target's unsigned cmp/jb at 0x2711 or 0x65 on rustc 1.95.0.
#[inline(always)]
fn reached(len: usize, first_rejected: usize) -> bool {
    len.min(first_rejected) == first_rejected
}

/// BatchModify (0x2cf0440), Cancel (0x2608ee0) and CancelByCloid (0x250f370).
/// Order has a separate selector without this check. On success the callee
/// receives the entire row iterator paired with the original context.
#[inline(always)]
pub fn select_batch<'a, T, C, K, E>(
    rows: &'a Rows<T>,
    context: &C,
    collect: impl FnOnce((Iter<'a, T>, &C)) -> Result<K, E>,
) -> Result<K, E>
where
    E: From<TooLong<'a, Rows<T>>>,
{
    if reached(rows.0.len(), 10_001) {
        return Err(TooLong(rows).into());
    }
    collect((rows.0.iter(), context))
}

impl TransferFields {
    /// 0x246d020 and 0x2392180. Resolve names only once all three fit.
    #[inline(always)]
    pub fn select<'a, C, K, E>(
        &'a self,
        context: &C,
        resolve: impl FnOnce(&C, &str, &str, &str) -> Result<K, E>,
    ) -> Result<K, E>
    where
        E: From<TooLong<'a, String>>,
    {
        if reached(self.from.len(), 101) {
            return Err(TooLong(&self.from).into());
        }
        if reached(self.to.len(), 101) {
            return Err(TooLong(&self.to).into());
        }
        if reached(self.token.len(), 101) {
            return Err(TooLong(&self.token).into());
        }
        resolve(context, &self.from, &self.to, &self.token)
    }
}
