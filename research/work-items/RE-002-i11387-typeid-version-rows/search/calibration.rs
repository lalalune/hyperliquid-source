// Prints the TypeIds of ../calibration.json. The crate must be compiled with a fixed metadata value:
//   rustc +1.95.0 --edition 2021 --crate-type lib --crate-name anyhow -C metadata=0123456789abcdef calibration.rs --cfg stub
//   rustc +1.95.0 --edition 2021 --extern anyhow=libanyhow.rlib calibration.rs && ./calibration
#![allow(dead_code)]
#[cfg(stub)]
pub struct Probe;
#[cfg(stub)]
pub mod error {
    pub struct V;
    #[repr(C)]
    pub struct ErrorImpl<E = ()> { vtable: &'static V, backtrace: Option<V>, _object: E }
    #[repr(C)]
    pub struct ContextError<C, E> { pub context: C, pub error: E }
    pub struct Borrowed<'a> { pub code: i32, text: &'a str }
    pub struct Both<'a, T> { pub text: &'a str, pub value: T }
}
#[cfg(stub)]
pub mod wrapper {
    #[repr(transparent)]
    pub struct MessageError<M>(pub M);
}
#[cfg(not(stub))]
fn show<T: 'static>(name: &str) {
    let id: [u8; 16] = unsafe { std::mem::transmute(std::any::TypeId::of::<T>()) };
    println!("{name} {}", id.iter().map(|b| format!("{b:02x}")).collect::<String>());
}
#[cfg(not(stub))]
fn main() {
    use anyhow::{error::*, wrapper::*, Probe};
    show::<Probe>("Probe");
    show::<ErrorImpl<Probe>>("error::ErrorImpl");
    show::<ContextError<Probe, Probe>>("error::ContextError");
    show::<MessageError<Probe>>("wrapper::MessageError");
    show::<Borrowed<'static>>("error::Borrowed");
    show::<Both<'static, Probe>>("error::Both");
}
