//! Compile-only drop glue probes. The three transparent wrappers keep the
//! outer collection arms distinct while each child uses recursive Token drop.
//! These layout witnesses do not assert source-level type names.
#![forbid(unsafe_op_in_unsafe_fn)]

#[global_allocator]
static J: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum Token {
    Address([u8; 20]),
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    Int([u64; 4]),
    Uint([u64; 4]),
    Bool(bool),
    String(String),
    FixedArray(Vec<Token>),
    Array(Vec<Token>),
    Tuple(Vec<Token>),
}
#[repr(transparent)]
pub struct Elem(Token);
#[repr(transparent)]
pub struct TupleElem(Token);
#[repr(transparent)]
pub struct FixedElem(Token);
pub enum Outer {
    Address([u8; 20]),
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    Int([u64; 4]),
    Uint([u64; 4]),
    Bool(bool),
    String(String),
    FixedArray(Vec<FixedElem>),
    Array(Vec<Elem>),
    Tuple(Vec<TupleElem>),
}
#[no_mangle]
pub fn dispose() -> unsafe fn(*mut Outer) {
    core::ptr::drop_in_place::<Outer>
}
#[no_mangle]
pub fn vector() -> unsafe fn(*mut Vec<Token>) {
    core::ptr::drop_in_place::<Vec<Token>>
}
