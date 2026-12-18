// MIT. Ownership model for the eth_call result. All nondropping payloads are opaque.
#[repr(C)]
struct Methods {
    prefix: [usize; 4],
    release: fn(&std::sync::atomic::AtomicPtr<()>, *const u8, usize),
}
#[repr(C)]
struct Bytes {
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
struct LogData(Vec<[u8; 32]>, Bytes);
struct Log(
    [u8; 20],
    LogData,
    #[cfg(not(movable))] std::marker::PhantomPinned,
);
enum Return {
    Call(Bytes),
    Create(Bytes, Option<[u8; 20]>),
}
// Negative tags carry no owned allocation. Nonnegative tags are capacities.
// This is a private compile-only ABI model. No arbitrary input is cast to Reason.
#[repr(C)]
struct Reason {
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
enum Execution {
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
        #[cfg(not(optional))]
        reason: Reason,
        #[cfg(optional)]
        reason: Option<String>,
        logs: Vec<Log>,
        gas: [u64; 4],
    },
}

#[repr(C)]
// The model reserves isize::MIN for absent. All other tags must be nonnegative.
// Opaque fields stand for length and a flag, whose meanings remain open.
struct Table {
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
struct Code(Bytes, Table, usize, std::sync::OnceLock<[u8; 32]>);
#[repr(C)]
struct Info {
    opaque: [u64; 9],
    code: Option<Arc<Code>>,
    tail: u64,
}
type Storage = std::collections::HashMap<
    [u64; 4],
    [u64; 9],
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
struct Account {
    index: u64,
    #[cfg(wide)]
    extra: u64,
    info: Info,
    storage: Storage,
    original: Option<Box<Info>>,
    flags: u64,
}
type State = std::collections::HashMap<
    [u8; 20],
    Account,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
struct Outcome(Execution, State);
type Output = Result<Outcome, (u64, Api)>;
