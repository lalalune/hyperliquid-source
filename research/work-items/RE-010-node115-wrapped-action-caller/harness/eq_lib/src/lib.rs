#![forbid(unsafe_code)]

pub trait UserKeyEq {
    fn inner_eq(&self, other: &Self) -> bool;
    fn outer_eq(&self, other: &Self) -> bool {
        self.inner_eq(other)
    }
}

impl<T: AsRef<[u8; 20]>> UserKeyEq for T {
    fn inner_eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}
