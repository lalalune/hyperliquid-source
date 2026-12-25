//! Parts that the node keeps in another crate: the shared default account and the period counter.
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

pub type User = [u8; 20];
#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { C0, C1, C2, C3, C4 }
#[repr(C)]
pub struct Account { pub head: [u64; 7], pub word: u32, pub class: Class }
pub static DEFAULT: LazyLock<Account> = LazyLock::new(|| Account { head: [black_box(0); 7], word: 0, class: Class::C0 });

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct PeriodCounter { pub count: u64, pub last: Time }
impl PeriodCounter {
    /// 0x420bdc0
    #[inline(never)]
    pub fn record(&mut self, now: &Time, period: NonZeroU64, limit: u64) -> bool {
        black_box((&mut *self, now, period, limit));
        black_box(true)
    }
}
