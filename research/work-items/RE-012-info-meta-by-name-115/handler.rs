//! #115 meta handler. Only the private function is compared.
use model::InfoError;
use peer::{project, resolve, InfoState, Response};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(always)]
fn bounded(name: String) -> Result<String, InfoError> {
    model::check_len_g(&name)?;
    Ok(name)
}

#[inline(never)]
unsafe fn handler(mut name: String, state: &InfoState) -> Result<Response, InfoError> {
    let name = bounded(std::mem::take(&mut name))?;
    let row = resolve(&state.names, &name)?;
    Ok(project(row, &state.contexts))
}

/// # Safety
/// Requires valid state and matching Rust implementations of all three
/// external operations described in peer.rs. Only for static comparison.
#[no_mangle]
pub unsafe fn query(name: String, state: &InfoState) -> Result<Response, InfoError> {
    handler(name, state)
}
