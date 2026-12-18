//! Two-sided map and its Debug form.
use std::fmt;

pub struct SideMap<T>(pub [T; 2]);

impl<T: fmt::Debug> fmt::Debug for SideMap<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SideMap(Bid => {:?}, Ask => {:?})", self.0[0], self.0[1])
    }
}

#[derive(Debug)]
pub struct Levels(pub [u64; 34]);

#[derive(Debug)]
pub struct Orders(pub [u32; 68]);
