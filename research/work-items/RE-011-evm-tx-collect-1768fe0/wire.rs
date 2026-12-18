//! Reth115 single-key map serializer. Object-only ABI model, MIT.
use hlevm::{EvmBlock, SealedBlockWire};
use rmp::{encode::ValueWriteError, Marker};
use rmp_serde::encode::Error;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Writer<'a>(pub &'a mut Vec<u8>);

// These call boundaries remain unresolved. Local adapters keep the direct
// calls separate from the cross-crate From implementation.
unsafe extern "Rust" {
    safe fn write_key(w: &mut Writer, key: &str) -> Result<(), ValueWriteError>;
    safe fn write_map(w: &mut Writer, n: u32) -> Result<Marker, ValueWriteError>;
    safe fn clone_block(b: &EvmBlock) -> EvmBlock;
    safe fn write_inner(b: &SealedBlockWire, w: &mut Writer) -> Result<(), Error>;
}
#[inline(never)]
fn clone_node(b: &EvmBlock) -> EvmBlock {
    clone_block(b)
}
#[inline(never)]
fn map(w: &mut Writer, n: u32) -> Result<Marker, ValueWriteError> {
    write_map(w, n)
}
#[inline(never)]
fn key(w: &mut Writer, s: &str) -> Result<(), ValueWriteError> {
    write_key(w, s)
}
#[inline(never)]
fn inner(b: &SealedBlockWire, w: &mut Writer) -> Result<(), Error> {
    write_inner(b, w)
}

#[no_mangle]
pub fn serialize(b: &EvmBlock, w: &mut Writer) -> Result<(), Error> {
    let block = SealedBlockWire::from(clone_node(b));
    wrap(&block, w)
}
#[inline(always)]
fn wrap(block: &SealedBlockWire, w: &mut Writer) -> Result<(), Error> {
    map(w, 1)?;
    key(w, "Reth115")?;
    inner(block, w)
}

#[no_mangle]
pub fn other_map(w: &mut Writer, n: u32) -> Result<Marker, ValueWriteError> {
    map(w, n)
}
#[no_mangle]
pub fn other_key(w: &mut Writer, s: &str) -> Result<(), ValueWriteError> {
    key(w, s)
}
// Keep generic lengths and the cold withdrawal destructor available out of line.
// This compilation emits objects only. No unresolved helper is executed.
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Option<Vec<rethp::Withdrawal>>> as *const ());
    std::hint::black_box(serialize as *const ());
    std::hint::black_box(other_map as *const ());
    std::hint::black_box(other_key as *const ());
}
