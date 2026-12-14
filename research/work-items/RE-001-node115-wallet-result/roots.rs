//! Compile-only adapters for the observed field offsets. No wallet is linked.
#![allow(dead_code)]
use node115_base::wallet_result::{Context, Fields, Rejection, Slot, checked_result};
use std::mem::MaybeUninit;

// Model the stack space available above the 32-byte temporary. Only the
// two-byte discriminant is initialized on entry to cleanup.
#[repr(C)]
struct Pending {
    reason: Rejection,
    space: MaybeUninit<[u64; 14]>,
}

// The error vtable supplies size 24 and alignment 8. Contents are opaque.
#[derive(Debug)]
struct Failure([u64; 3]);
pub struct State([u64; 2]);
#[repr(C)]
pub struct Answer([u64; 8], u8);

unsafe extern "Rust" {
    safe fn wallet_op(out: &mut Answer, state: &State, data: &[u8; 32]);
    safe fn cleanup_failure(error: &mut Failure);
    safe fn release(error: &mut Pending);
}
impl Drop for Failure {
    #[inline(never)]
    fn drop(&mut self) {
        cleanup_failure(self)
    }
}
impl Drop for Pending {
    #[inline(never)]
    fn drop(&mut self) {
        release(self)
    }
}

// Both load orders have identical predicates. Keep the other order as a
// same-width negative control for every pair of offsets.
macro_rules! number {
    (borrow, $req:ident) => {
        &$req.number
    };
    (copy, $req:ident) => {
        &{ $req.number }
    };
}
macro_rules! probe {
    ($name:ident, $mode:ident, $number:literal, $marker:literal) => {
        pub mod $name {
            use super::*;

            #[repr(C)]
            pub struct Request {
                prefix: [u64; $number / 8],
                number: u64,
                gap: [u8; $marker - $number - 8],
                marker: u8,
            }
            unsafe extern "Rust" {
                #[link_name = concat!("input_", stringify!($name))]
                safe fn input(request: &Request) -> Result<[u8; 32], Failure>;
            }
            // Stand in for the distinct direct callee. Its body stays outside
            // the comparison. The paired caller supplies the binding.
            #[inline(never)]
            fn prepare(request: &Request) -> Result<[u8; 32], Failure> {
                input(request)
            }

            #[unsafe(no_mangle)]
            pub fn $name<'a>(
                dst: &'a mut Slot<Answer>,
                req: &Request,
                expected: u8,
                ctx: &Context,
                state: &State,
            ) -> &'a mut Slot<Answer> {
                let fields = Fields {
                    marker: req.marker,
                    number: number!($mode, req),
                };
                checked_result(
                    dst,
                    fields,
                    expected,
                    ctx,
                    || prepare(req),
                    |target, bytes| wallet_op(target, state, bytes),
                    |reason| Pending {
                        reason,
                        space: MaybeUninit::uninit(),
                    },
                );
                dst
            }
        }
    };
}
probe!(copy_32_40, copy, 32, 40);
probe!(borrow_32_40, borrow, 32, 40);
probe!(copy_32_60, copy, 32, 60);
probe!(borrow_32_60, borrow, 32, 60);
probe!(copy_32_61, copy, 32, 61);
probe!(borrow_32_61, borrow, 32, 61);
probe!(copy_40_48, copy, 40, 48);
probe!(borrow_40_48, borrow, 40, 48);
probe!(copy_40_68, copy, 40, 68);
probe!(borrow_40_68, borrow, 40, 68);
probe!(copy_56_64, copy, 56, 64);
probe!(borrow_56_64, borrow, 56, 64);
probe!(copy_56_65, copy, 56, 65);
probe!(borrow_56_65, borrow, 56, 65);
probe!(copy_56_84, copy, 56, 84);
probe!(borrow_56_84, borrow, 56, 84);
probe!(copy_64_72, copy, 64, 72);
probe!(borrow_64_72, borrow, 64, 72);
probe!(copy_80_88, copy, 80, 88);
probe!(borrow_80_88, borrow, 80, 88);
probe!(copy_104_112, copy, 104, 112);
probe!(borrow_104_112, borrow, 104, 112);
probe!(copy_168_181, copy, 168, 181);
probe!(borrow_168_181, borrow, 168, 181);
probe!(copy_176_184, copy, 176, 184);
probe!(borrow_176_184, borrow, 176, 184);
