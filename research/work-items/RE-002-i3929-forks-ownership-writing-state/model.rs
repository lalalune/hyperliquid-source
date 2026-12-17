// SPDX-License-Identifier: MIT
// Independent typed formatting/layout experiment; never executed.
#[derive(Debug)]
pub enum Kind { Chunked, Length(u64), CloseDelimited }
#[derive(Debug)]
pub struct Encoder { kind: Kind, is_last: Flag }
#[cfg(not(negative_flag))] type Flag = bool;
#[cfg(negative_flag)] type Flag = u8;
#[derive(Debug)]
pub enum Writing { Init, Body(Encoder), KeepAlive, #[cfg(not(negative_label))] Closed, #[cfg(negative_label)] ShutIt }
fn main() { std::hint::black_box(<Writing as std::fmt::Debug>::fmt as fn(&Writing, &mut std::fmt::Formatter)->std::fmt::Result); }
// Static ABI witnesses: inspected as data, never executed.
#[cfg(not(negative_flag))] const FLAG: Flag = false;
#[cfg(negative_flag)] const FLAG: Flag = 0;
#[used] #[no_mangle] pub static STATE_INIT: Writing = Writing::Init;
#[used] #[no_mangle] pub static STATE_KEEP: Writing = Writing::KeepAlive;
#[cfg(not(negative_label))]
#[used] #[no_mangle] pub static STATE_CLOSED: Writing = Writing::Closed;
#[cfg(negative_label)]
#[used] #[no_mangle] pub static STATE_CLOSED: Writing = Writing::ShutIt;
#[used] #[no_mangle] pub static STATE_CHUNKED: Writing = Writing::Body(Encoder {kind: Kind::Chunked, is_last: FLAG});
#[used] #[no_mangle] pub static STATE_LENGTH_ZERO: Writing = Writing::Body(Encoder {kind: Kind::Length(0), is_last: FLAG});
#[used] #[no_mangle] pub static STATE_LENGTH_MAX: Writing = Writing::Body(Encoder {kind: Kind::Length(u64::MAX), is_last: FLAG});
#[used] #[no_mangle] pub static STATE_DELIMITED: Writing = Writing::Body(Encoder {kind: Kind::CloseDelimited, is_last: FLAG});
