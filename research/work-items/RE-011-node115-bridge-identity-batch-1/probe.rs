#![allow(dead_code)]
use bridge::{BridgeRequestKey, WithdrawalMutationRequest};
use std::sync::LazyLock;

#[repr(C)]
pub struct Owner {
    prefix: [u64; 16],
    requests: [u64; 41],
    balance: u64,
}

#[derive(Debug)]
#[repr(u16)]
pub enum Failure {
    Payload([u128; 6]) = 0,
    Duplicate = 0x9e,
    Last = 417,
}

unsafe extern "Rust" {
    safe fn cleanup(error: &mut Failure);
    safe fn insert_request(
        requests: &mut [u64; 41],
        key: &BridgeRequestKey,
        request: &WithdrawalMutationRequest,
    ) -> Result<(), Failure>;
    safe fn mode() -> String;
}
#[inline(never)]
fn dispose(error: &mut Failure) {
    cleanup(error)
}
impl Drop for Failure {
    #[inline(always)]
    fn drop(&mut self) {
        dispose(self)
    }
}
static MODE: LazyLock<String> = LazyLock::new(|| mode());

#[inline(never)]
fn insert(
    requests: &mut [u64; 41],
    key: &BridgeRequestKey,
    request: &WithdrawalMutationRequest,
) -> Result<(), Failure> {
    insert_request(requests, key, request)
}

impl bridge::state::WithdrawalStore for Owner {
    type Error = Failure;
    fn insert_request(
        &mut self,
        key: &BridgeRequestKey,
        request: &WithdrawalMutationRequest,
    ) -> Result<(), Failure> {
        insert(&mut self.requests, key, request)
    }
    fn balance(&mut self) -> &mut u64 {
        &mut self.balance
    }
}

#[no_mangle]
pub fn withdraw(
    owner: &mut Owner,
    address: [u8; 20],
    recipient: &[u8; 20],
    amount: u64,
    word: u64,
) {
    bridge::state::record_withdrawal(owner, address, recipient, amount, word, &MODE);
}
