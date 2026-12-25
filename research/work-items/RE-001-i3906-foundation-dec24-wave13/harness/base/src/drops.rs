#![allow(dead_code)]
use std::{any::Any, ptr::drop_in_place, sync::Arc, task::Poll};
// MIT. Ownership model for the eth_call result. All nondropping payloads are opaque.
#[repr(C)]
pub struct Methods {
    prefix: [usize; 4],
    release: fn(&std::sync::atomic::AtomicPtr<()>, *const u8, usize),
}
#[repr(C)]
pub struct Bytes {
    methods: &'static Methods,
    ptr: *const u8,
    len: usize,
    data: std::sync::atomic::AtomicPtr<()>,
}
impl Drop for Bytes {
    #[inline(always)]
    fn drop(&mut self) {
        (self.methods.release)(&self.data, self.ptr, self.len)
    }
}
pub struct LogData(Vec<[u8; 32]>, Bytes);
pub struct Log(
    [u8; 20],
    LogData,
    std::marker::PhantomPinned,
);
pub enum Return {
    Call(Bytes),
    Create(Bytes, Option<[u8; 20]>),
}
// Negative tags carry no owned allocation. Nonnegative tags are capacities.
// This is a private compile-only ABI model. No arbitrary input is cast to Reason.
#[repr(C)]
pub struct Reason {
    tag: isize,
    ptr: *mut u8,
    opaque: usize,
}
impl Drop for Reason {
    #[inline(always)]
    fn drop(&mut self) {
        if self.tag < 0 {
            return;
        }
        let n = self.tag as usize;
        let ptr = self.ptr;
        // SAFETY: the modeled owned variant requires a unique Vec<u8> allocation
        // of capacity n, including a non-null dangling pointer for n == 0.
        // No initialized length is needed to release byte storage.
        unsafe { drop(Vec::from_raw_parts(ptr, 0, n)) }
    }
}
pub enum Execution {
    Success {
        logs: Vec<Log>,
        output: Return,
        gas: [u64; 4],
        reason: u8,
    },
    Revert {
        logs: Vec<Log>,
        output: Bytes,
        gas: [u64; 4],
    },
    Halt {
        reason: Reason,
        logs: Vec<Log>,
        gas: [u64; 4],
    },
}

#[repr(C)]
// The model reserves isize::MIN for absent. All other tags must be nonnegative.
// Opaque fields stand for length and a flag, whose meanings remain open.
pub struct Table {
    tag: isize,
    ptr: *mut u8,
    opaque: (u64, bool),
}
impl Drop for Table {
    fn drop(&mut self) {
        if self.tag != isize::MIN {
            // SAFETY: the same byte allocation invariant as Reason applies here.
            unsafe { drop(Vec::from_raw_parts(self.ptr, 0, self.tag as usize)) }
        }
    }
}
pub struct Code(Bytes, Table, usize, std::sync::OnceLock<[u8; 32]>);
#[repr(C)]
pub struct Info {
    opaque: [u64; 9],
    code: Option<Arc<Code>>,
    tail: u64,
}
pub type Storage = std::collections::HashMap<
    [u64; 4],
    [u64; 9],
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
pub struct Account {
    index: u64,
    info: Info,
    storage: Storage,
    original: Option<Box<Info>>,
    flags: u64,
}
pub type State = std::collections::HashMap<
    [u8; 20],
    Account,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
pub struct Outcome(Execution, State);
pub type Output = Result<Outcome, (u64, Api)>;
pub enum Api {
    V0([u64; 9]),
    V1([u8; 3]),
    V2,
    V3(u64, Box<dyn Any>),
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15(u64, Box<dyn Any>),
    V16,
    V17,
    V18,
    V19,
    V20,
    V21(String),
    V22,
    V23,
    V24,
    V25,
    V26,
    V27(String),
    V28,
    V29(String),
    V30(String),
    V31(u64, String),
    V32,
    V33,
    V34(Option<String>, Option<Box<str>>, u64, u64),
    V35,
    V36(Box<dyn std::error::Error + Send + Sync>),
}

pub struct JoinError { repr: Repr, id: std::num::NonZeroU64 }
pub enum Repr { Cancelled, Panic(Box<dyn Any + Send>) }
pub type Joined = Poll<Result<Output, JoinError>>;
