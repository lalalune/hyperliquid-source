//! The profiled lock as far as this function uses it.
/// 24 bytes with the tag first.
pub enum Operation {
    Name(&'static str),
    Other(&'static str),
}

pub struct LockId([u64; 4], bool);

impl LockId {
    /// Stand-in for 0x4f16620, the lock scope that returns a word and a float.
    #[inline(never)]
    #[track_caller]
    pub fn scope<R>(&self, run: impl FnOnce() -> R, operation: &Operation, rayon: bool) -> R {
        let text = match operation { Operation::Name(x) => x, Operation::Other(y) => y };
        eprintln!("{} {text} {} {rayon}", self.0[1], std::panic::Location::caller());
        run()
    }
}

/// The fields up to the lock identity at +0x130.
#[repr(C)]
pub struct Lock {
    pub value: Option<f64>,
    rest: [u64; 0x120 / 8],
    pub id: LockId,
}

impl Lock {
    #[track_caller]
    #[inline(always)]
    pub fn read(&self, name: &'static str) -> Option<f64> {
        let operation = Operation::Name(name);
        self.id.scope(|| self.value, &operation, false)
    }
}

