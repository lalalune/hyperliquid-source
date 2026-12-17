//! Opaque collaborators of the node #115 info-server handlers.
//!
//! Everything here stands in for code that lives outside the compared
//! function bodies (other crates of the node, or outlined helpers).  Only the
//! call ABI visible at the call sites is modelled; the bodies are placeholders
//! and are never compared against the target.
#![forbid(unsafe_code)]

pub mod error;
pub use error::{Big, InfoError, Lim, Wide};
use core::mem::MaybeUninit;

use core::hint::black_box;

/// Field block of the state object, sized so that members land on the offsets
/// the handlers address.
#[repr(C)]
pub struct InfoState {
    pub _p0: [u8; 0x90],
    /// +0x90
    pub contexts: Contexts,
    pub _p1: [u8; 0x1330 - 0x90 - 8],
    /// +0x1330
    pub names: Names,
}

pub struct Contexts(pub u64);
pub struct Names(pub u64);

impl Names {
    /// Resolve a request string to an index (GOT call at 0x64e6a68).
    #[inline(never)]
    pub fn resolve(&self, name: &str) -> Result<u64, InfoError> {
        if black_box(self.0) == 0 {
            return Err(InfoError::K002);
        }
        Ok(black_box(name.len() as u64))
    }
}

/// Context lookup by resolved index (GOT call at 0x64e5090).
#[inline(never)]
pub fn context_for(index: u64, contexts: &Contexts) -> [u64; 8] {
    black_box([index ^ contexts.0; 8])
}

/// 20-byte account key carried by user-scoped requests.
#[derive(Clone, Copy, Debug)]
pub struct UserKey(pub [u8; 20]);

/// Read scope handed to the outlined user queries.  The 32-bit tag at +0 and
/// the state reference at +8 are what the handlers store.
pub enum Scope<'a> {
    State(&'a InfoState),
    Height(u32),
}

/// 0xa8-byte row produced by the open-order scan.
pub struct ScanRow(pub [u64; 21]);

/// Row of the collected response vector.
pub struct ResponseRow(pub [u64; 21]);

impl From<ScanRow> for ResponseRow {
    #[inline(never)]
    fn from(row: ScanRow) -> Self {
        ResponseRow(black_box(row.0))
    }
}

/// Zero-sized scope marker with an empty destructor.
pub struct Scoped;
impl Drop for Scoped {
    #[inline(always)]
    fn drop(&mut self) {}
}


pub fn check_len_g(text: &str) -> Result<(), InfoError> {
    let _scope = Scoped;
    if text.len() > 100 {
        return Err(InfoError::TextTooLong(MaybeUninit::uninit(), MaybeUninit::uninit(), text.len()));
    }
    Ok(())
}

pub fn check_len_a(text: &str) -> Result<(), InfoError> {
    let _scope = Scoped;
    if text.len() > 100 {
        return Err(InfoError::TooLongA(Big { pad: MaybeUninit::uninit(), len: text.len(), rest: MaybeUninit::uninit() }));
    }
    Ok(())
}

pub fn check_len_b(text: &str) -> Result<(), InfoError> {
    let _scope = Scoped;
    if text.len() > 100 {
        return Err(InfoError::TooLongB([MaybeUninit::uninit(), MaybeUninit::uninit(), MaybeUninit::new(text.len())]));
    }
    Ok(())
}

pub fn check_len_c(text: &str) -> Result<(), InfoError> {
    let _scope = Scoped;
    if text.len() > 100 {
        return Err(InfoError::TooLongC(Lim { a: MaybeUninit::uninit(), b: MaybeUninit::uninit(), len: text.len() }));
    }
    Ok(())
}

impl InfoState {
    #[inline]
    pub fn context_by_name(&self, name: &str) -> Result<[u64; 8], InfoError> {
        let index = self.names.resolve(name)?;
        Ok(context_for(index, &self.contexts))
    }
}
