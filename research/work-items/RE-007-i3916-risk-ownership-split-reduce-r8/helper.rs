// Independently authored from #115 instruction observations. MIT.
// Dependency boundaries are explicit; this is not a scheduler implementation.
#![allow(clippy::missing_safety_doc)]
use std::mem::MaybeUninit;
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List { pub head: *mut Node, pub tail: *mut Node, pub len: usize }
#[repr(C)]
pub struct Node { pub cap: usize, pub data: *mut u8, pub len: usize, pub next: *mut Node, pub prev: *mut Node }
#[repr(C)]
pub struct Folder { pub cap: usize, pub data: usize, pub len: usize, pub capture: usize }
#[repr(C)]
pub struct Vector { pub cap: usize, pub data: usize, pub len: usize }
#[repr(C)]
pub struct Pair { pub left: List, pub right: List }
#[repr(C)]
pub struct Closure {
    pub total: *const usize, pub half: *const usize, pub budget: *const usize,
    pub right: *const u64, pub right_len: usize, pub capture: usize,
    pub left_total: *const usize, pub left_budget: *const usize,
    pub left: *const u64, pub left_len: usize, pub left_capture: usize,
}
unsafe extern "C-unwind" {
    fn fold(out: *mut Vector, input: *const Folder, begin: *const u64, end: *const u64);
    fn complete(out: *mut List, input: *const Vector);
    fn worker_slot(zero: usize) -> *const *const u8;
    fn global_registry() -> *const *const u8;
    // Explicit abstraction of the target's two fs:-0x488 reads, not a TLS ABI claim.
    fn read_worker_tls() -> *const u8;
    fn join(out: *mut Pair, closure: *const Closure, worker: *const u8, injected: u8);
    fn cold(out: *mut Pair, registry_80: *const u8, closure: *const Closure);
    fn cross(out: *mut Pair, registry_80: *const u8, worker: *const u8, closure: *const Closure);
    fn free_sized(ptr: *mut u8, bytes: usize, flags: u32);
    fn bad_split() -> !;
}
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn mark_split_reduce(out: *mut List, total: usize, stolen: u8,
    budget: usize, min: usize, ids: *const u64, ids_len: usize, capture: usize) {
    let half = total / 2;
    if half < min || (stolen == 0 && budget == 0) {
        let input = Folder { cap: 0, data: 8, len: 0, capture };
        let mut folded = MaybeUninit::<Vector>::uninit();
        fold(folded.as_mut_ptr(), &input, ids, ids.wrapping_add(ids_len));
        complete(out, folded.as_ptr());
        return;
    }
    let budget = if stolen != 0 {
        let worker = *worker_slot(0);
        let registry = if worker.is_null() { *global_registry() }
            else { *worker.add(0x110).cast::<*const u8>() };
        (budget / 2).max(*registry.add(0x208).cast::<usize>())
    } else { budget / 2 };
    let Some(right_len) = ids_len.checked_sub(half) else { bad_split() };
    let closure = Closure { total: &total, half: &half, budget: &budget,
        right: ids.wrapping_add(half), right_len, capture, left_total: &half,
        left_budget: &budget, left: ids, left_len: half, left_capture: capture };
    let mut result = MaybeUninit::<Pair>::uninit();
    let worker = read_worker_tls();
    if !worker.is_null() {
        join(result.as_mut_ptr(), &closure, worker, 0);
    } else {
        let registry = *global_registry();
        let worker = read_worker_tls();
        if worker.is_null() {
            cold(result.as_mut_ptr(), registry.add(0x80), &closure);
        } else if *worker.add(0x110).cast::<*const u8>() != registry {
            cross(result.as_mut_ptr(), registry.add(0x80), worker, &closure);
        } else {
            join(result.as_mut_ptr(), &closure, worker, 0);
        }
    }
    let Pair { left, right } = result.assume_init();
    if left.tail.is_null() {
        out.write(right);
        // The target also retains this cleanup when head != null but tail == null.
        let mut node = left.head;
        while !node.is_null() {
            let next = (*node).next;
            if !next.is_null() { (*next).prev = std::ptr::null_mut(); }
            if (*node).cap != 0 {
                free_sized((*node).data, (*node).cap.wrapping_mul(24), 0);
            }
            free_sized(node.cast(), 40, 0);
            node = next;
        }
    } else if right.head.is_null() {
        out.write(left);
    } else {
        (*left.tail).next = right.head;
        (*right.head).prev = left.tail;
        out.write(List { head: left.head, tail: right.tail, len: left.len.wrapping_add(right.len) });
    }
}
#[cfg(test)]
mod tests;
