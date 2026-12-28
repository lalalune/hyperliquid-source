// SPDX-License-Identifier: MIT
//! Offline #115 request layout. Opaque helpers are never linked or executed.
//! The input probe assumes initialized storage, including inactive words.
#![allow(dead_code)]
use chrono::Utc;
#[repr(C)]
struct Nonce(u32, u32, u64);
struct Action([u64; 30]);
pub struct Signature([u64; 9]);
#[repr(C)]
pub struct Input {
    nonce: Nonce,
    action: Action,
    provider: u64,
    vault: Option<[u8; 20]>,
    network: bool,
}
#[repr(C)]
pub struct Context {
    expiry: Option<u64>,
    nonce: u64,
    vault: Option<[u8; 20]>,
}
#[repr(C)]
pub struct Request {
    expiry: Option<u64>,
    action: Action,
    sig: Signature,
    nonce: u64,
    vault: Option<[u8; 20]>,
    state: u8,
}
unsafe extern "Rust" {
    fn next_nonce() -> u64;
    fn classify(a: &Action) -> bool;
    fn release(a: &mut Action);
    fn opaque(a: &Action, network: bool, info: Context, provider: u64) -> Signature;
}
#[inline(never)]
fn destroy(x: &mut Action) {
    unsafe { release(x) }
}
impl Drop for Action {
    #[inline(always)]
    fn drop(&mut self) {
        destroy(self)
    }
}
#[inline(never)]
fn expiring(a: &Action) -> bool {
    unsafe { classify(a) }
}
impl Input {
    #[inline(never)]
    pub fn handle(self) -> Request {
        let Self {
            network,
            action,
            provider,
            nonce,
            vault,
        } = self;
        let nonce = if nonce.0 == 1 {
            nonce.2
        } else {
            unsafe { next_nonce() }
        };
        let expiry =
            expiring(&action).then(|| Utc::now().timestamp_millis().max(0) as u64 + 30_000);
        finish(action, network, expiry, nonce, vault, provider)
    }
}
#[inline(always)]
fn finish(
    action: Action,
    network: bool,
    expiry: Option<u64>,
    nonce: u64,
    vault: Option<[u8; 20]>,
    provider: u64,
) -> Request {
    let sig = unsafe {
        opaque(
            &action,
            network,
            Context {
                vault,
                nonce,
                expiry,
            },
            provider,
        )
    };
    Request {
        action,
        sig,
        vault,
        state: 0,
        nonce,
        expiry,
    }
}

// The nonce is obtained before handoff in the three node-runtime callers.
pub fn fresh(mut input: Input) -> Request {
    input.nonce = Nonce(1, 0, unsafe { next_nonce() });
    input.handle()
}
