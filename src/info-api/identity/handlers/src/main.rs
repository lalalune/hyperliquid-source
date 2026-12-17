//! Independently authored reconstructions of node #115 info-server handler
//! bodies (`info_server/src/abci_state_info_handler.rs` address cluster).
//! Each `h_<va>` function is compared byte-for-byte with the target FDE that
//! starts at that virtual address.
#![forbid(unsafe_code)]

use core::hint::black_box;
use info_api_identity_model::*;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;


#[inline(always)]
fn bounded_g(text: String) -> Result<String, InfoError> {
    check_len_g(&text)?;
    Ok(text)
}

#[inline(never)]
fn h_297b760_g(name: String, state: &InfoState) -> Result<[u64; 8], InfoError> {
    let name = bounded_g(name)?;
    state.context_by_name(&name)
}

#[inline(always)]
fn bounded_a(text: String) -> Result<String, InfoError> {
    check_len_a(&text)?;
    Ok(text)
}

#[inline(never)]
fn h_297b760_a(name: String, state: &InfoState) -> Result<[u64; 8], InfoError> {
    let name = bounded_a(name)?;
    state.context_by_name(&name)
}

#[inline(always)]
fn bounded_b(text: String) -> Result<String, InfoError> {
    check_len_b(&text)?;
    Ok(text)
}

#[inline(never)]
fn h_297b760_b(name: String, state: &InfoState) -> Result<[u64; 8], InfoError> {
    let name = bounded_b(name)?;
    state.context_by_name(&name)
}

#[inline(always)]
fn bounded_c(text: String) -> Result<String, InfoError> {
    check_len_c(&text)?;
    Ok(text)
}

#[inline(never)]
fn h_297b760_c(name: String, state: &InfoState) -> Result<[u64; 8], InfoError> {
    let name = bounded_c(name)?;
    state.context_by_name(&name)
}

fn main() {
    let state: Box<InfoState> = black_box(None).unwrap();
    let _ = black_box(h_297b760_g(black_box(String::new()), &state));
    let _ = black_box(h_297b760_a(black_box(String::new()), &state));
    let _ = black_box(h_297b760_b(black_box(String::new()), &state));
    let _ = black_box(h_297b760_c(black_box(String::new()), &state));
}
