//! Opcode tables and EVM runs for the hosts Direct, Cached.
#![forbid(unsafe_code)]
#![allow(unused_imports)]
// named so that rustc loads the crate: `#[inline(never)]` generics that it already instantiated are shared, not compiled again
extern crate opcode_base as _;
extern crate opcode_cb as _;
extern crate opcode_cd as _;
use core::hint::black_box;
use opcode_hosts::{Host, StateDb, Direct, Cached};
use revm::interpreter::{instructions::{instruction_table, InstructionTable}, interpreter::EthInterpreter};

#[cfg(feature = "tab0")]
#[inline(never)]
pub fn h1(i: usize) -> bool {
    static T: InstructionTable<EthInterpreter, Host<Direct>> = instruction_table::<EthInterpreter, Host<Direct>>();
    let t = black_box(&T);
    black_box(&t[i & 255]);
    i > 256
}

#[cfg(feature = "plain0")]
#[inline(never)]
pub fn plain_h1(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::plain::<Direct>(state, buf)
}

#[cfg(feature = "inspect0")]
#[inline(never)]
pub fn inspect_h1(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::inspect::<Direct>(state, buf)
}

#[cfg(feature = "many0")]
#[inline(never)]
pub fn many_h1(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::many::<Direct>(state, buf)
}

#[cfg(feature = "tab1")]
#[inline(never)]
pub fn h3(i: usize) -> bool {
    static T: InstructionTable<EthInterpreter, Host<Cached>> = instruction_table::<EthInterpreter, Host<Cached>>();
    let t = black_box(&T);
    black_box(&t[i & 255]);
    i > 256
}

#[cfg(feature = "plain1")]
#[inline(never)]
pub fn plain_h3(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::plain::<Cached>(state, buf)
}

#[cfg(feature = "inspect1")]
#[inline(never)]
pub fn inspect_h3(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::inspect::<Cached>(state, buf)
}

#[cfg(feature = "many1")]
#[inline(never)]
pub fn many_h3(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::many::<Cached>(state, buf)
}

#[cfg(feature = "commit1")]
#[inline(never)]
pub fn commit(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::commit(state, buf)
}
