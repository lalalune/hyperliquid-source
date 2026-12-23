#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use jsonrpsee::core::RegisterMethodError;

#[inline(never)]
fn register(name: &'static str) -> Result<(), RegisterMethodError> {
    match std::hint::black_box(name.len()) {
        0 => Err(RegisterMethodError::AlreadyRegistered(name.to_owned())),
        1 => Err(RegisterMethodError::SubscriptionNameConflict(name.to_owned())),
        2 => Err(RegisterMethodError::MethodNotFound(name.to_owned())),
        _ => Ok(()),
    }
}

fn main() {
    register(std::hint::black_box("eth_chainId")).unwrap();
    let e = std::hint::black_box(register("x")).unwrap_err();
    println!("{e:?}");
}
