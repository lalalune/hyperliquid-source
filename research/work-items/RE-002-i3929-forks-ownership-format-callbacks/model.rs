// SPDX-License-Identifier: MIT
include!("append.rs");
#[cfg_attr(not(executable), no_mangle)]
pub fn main() {
    let c: fn(&mut Chunk, char) -> std::fmt::Result = <Chunk as std::fmt::Write>::write_char;
    let f: fn(&mut Chunk, std::fmt::Arguments<'_>) -> std::fmt::Result = <Chunk as std::fmt::Write>::write_fmt;
    let s: fn(&mut Chunk, &str) -> std::fmt::Result = <Chunk as std::fmt::Write>::write_str;
    std::hint::black_box((c, f, s));
}
