#![forbid(unsafe_code)]
#[path = "hub.rs"]
mod evm_hub;
fn main() {
    evm_hub::run();
}
