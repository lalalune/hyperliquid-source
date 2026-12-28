// RE-010 #3919. Post-reader payload only. No wire or calendar validation.
#![no_std]
use core::num::NonZeroU32;

#[repr(C)]
pub struct Counter {
    pub count: u64,
    pub date: NonZeroU32,
    pub time_words: [u32; 2],
}

pub const fn resolve(count: u64, date: u32, time_words: [u32; 2]) -> Counter {
    match NonZeroU32::new(date) {
        Some(date) => Counter { count, date, time_words },
        None => Counter {
            count: 0,
            date: NonZeroU32::new(0xf6401a).unwrap(),
            time_words: [0; 2],
        },
    }
}

const _: () = {
    assert!(core::mem::size_of::<Counter>() == 24);
    assert!(core::mem::offset_of!(Counter, date) == 8);
    assert!(core::mem::offset_of!(Counter, time_words) == 12);
};
