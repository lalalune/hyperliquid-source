//! Opcode tables and EVM runs for the hosts E1, E3.
#![forbid(unsafe_code)]
#![allow(unused_imports)]
// named so that rustc loads the crate: `#[inline(never)]` generics that it already instantiated are shared, not compiled again
extern crate opcode_base as _;
extern crate opcode_cb as _;
extern crate opcode_cd as _;
extern crate opcode_ce as _;
use core::hint::black_box;
use opcode_hosts::{Db, Host, E1, E3};
use revm::interpreter::{instructions::{instruction_table, InstructionTable}, interpreter::EthInterpreter};


#[cfg(feature = "tab0")]
#[inline(never)]
pub fn h1(i: usize) -> bool {
    static T: InstructionTable<EthInterpreter, Host<E1>> = instruction_table::<EthInterpreter, Host<E1>>();
    let t = black_box(&T);
    black_box(&t[i & 255]);
    i > 256
}

#[cfg(feature = "commit0")]
#[inline(never)]
pub fn commit_h1(db: Db<E1>, buf: &[u8]) -> bool {
    opcode_hosts::commit(db, buf)
}

#[cfg(feature = "plain0")]
#[inline(never)]
pub fn plain_h1(db: Db<E1>, buf: &[u8]) -> bool {
    opcode_hosts::plain(db, buf)
}

#[cfg(feature = "inspect0")]
#[inline(never)]
pub fn inspect_h1(db: Db<E1>, buf: &[u8]) -> bool {
    opcode_hosts::inspect(db, buf)
}

#[cfg(feature = "tab1")]
#[inline(never)]
pub fn h3(i: usize) -> bool {
    static T: InstructionTable<EthInterpreter, Host<E3>> = instruction_table::<EthInterpreter, Host<E3>>();
    let t = black_box(&T);
    black_box(&t[i & 255]);
    i > 256
}

#[cfg(feature = "commit1")]
#[inline(never)]
pub fn commit_h3(db: Db<E3>, buf: &[u8]) -> bool {
    opcode_hosts::commit(db, buf)
}

#[cfg(feature = "plain1")]
#[inline(never)]
pub fn plain_h3(db: Db<E3>, buf: &[u8]) -> bool {
    opcode_hosts::plain(db, buf)
}

#[cfg(feature = "inspect1")]
#[inline(never)]
pub fn inspect_h3(db: Db<E3>, buf: &[u8]) -> bool {
    opcode_hosts::inspect(db, buf)
}
