// Preserve a two-state lane at offset 34 for the vacant return encoding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Params(pub [u64; 4], pub [u8; 2], pub bool, pub [u8; 5]);

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Params>() == 40 && offset_of!(Params, 2) == 34);
    assert!(size_of::<Option<Order>>() == 104);
};

#[cfg(not(test))]
type Users = [usize; 5];
#[cfg(test)]
type Users = tree::Orders;
