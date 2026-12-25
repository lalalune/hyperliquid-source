use crate::error::{Error, Result};
use std::hint::black_box;

/// Name and description, 48 bytes.
#[derive(Clone)]
pub struct Names { pub name: String, pub text: String }

impl Names {
    /// Contract: 0x3675dd0.
    #[inline(never)]
    pub fn checked(self) -> Result<Names> {
        if self.name.len() > black_box(9) { return Err(Error::Outcome(crate::error::Code(1))); }
        Ok(self)
    }
}

/// What the action carries.
pub struct Spec { pub names: Names, pub sides: [String; 2], pub token: u64 }

#[inline(never)]
pub fn others(rows: &[Names], out: &mut Vec<Names>, sides: &[String; 2], s: &mut Vec<[String; 2]>) {
    for r in rows { if r.name.len() > 3 { out.push(r.clone()); } }
    s.push(sides.clone());
    s.push(sides.clone());
}

pub fn keep() {
    black_box(others as fn(&_, &mut _, &_, &mut _));
    black_box(std::ptr::drop_in_place::<Names> as unsafe fn(_));
}

