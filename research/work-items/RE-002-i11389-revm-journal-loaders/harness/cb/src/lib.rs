//! Opcode tables and EVM runs for the hosts Direct, Second.
#![forbid(unsafe_code)]
#![allow(unused_imports)]
// named so that rustc loads the crate: `#[inline(never)]` generics that it already instantiated are shared, not compiled again
extern crate opcode_base as _;
use core::hint::black_box;
use opcode_hosts::{Host, StateDb, Direct, Second};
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
pub fn h2(i: usize) -> bool {
    static T: InstructionTable<EthInterpreter, Host<Second>> = instruction_table::<EthInterpreter, Host<Second>>();
    let t = black_box(&T);
    black_box(&t[i & 255]);
    i > 256
}

#[cfg(feature = "plain1")]
#[inline(never)]
pub fn plain_h2(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::plain::<Second>(state, buf)
}

#[cfg(feature = "inspect1")]
#[inline(never)]
pub fn inspect_h2(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::inspect::<Second>(state, buf)
}

#[cfg(feature = "many1")]
#[inline(never)]
pub fn many_h2(state: &'static StateDb, buf: &[u8]) -> bool {
    opcode_hosts::many::<Second>(state, buf)
}
