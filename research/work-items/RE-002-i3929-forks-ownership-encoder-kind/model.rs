// SPDX-License-Identifier: MIT
// Independently authored enum probe; no target addresses or machine bytes.
#[cfg(negative_signed)]
type Count = i64;
#[cfg(not(negative_signed))]
type Count = u64;
#[derive(Debug)]
pub enum Kind {
    Chunked,
    #[cfg(not(negative_label))]
    Length(Count),
    #[cfg(negative_label)]
    Extent(Count),
    CloseDelimited,
}
fn main() {
    std::hint::black_box(<Kind as std::fmt::Debug>::fmt
        as fn(&Kind, &mut std::fmt::Formatter) -> std::fmt::Result);
}
