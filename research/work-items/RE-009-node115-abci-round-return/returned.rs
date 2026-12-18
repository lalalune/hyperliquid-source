// The two trailing vectors share a destructor and an element stride.
#[repr(C)]
pub struct Pair(Head, Outcome);

#[repr(C)]
pub struct Returned(Vec<Pair>, Vec<Side>, Vec<Side>);

const _: () = {
    assert!(size_of::<Pair>() == 304);
    assert!(std::mem::offset_of!(Pair, 1) == 240);
    assert!(size_of::<Side>() == 104);
    assert!(size_of::<Returned>() == 72);
    assert!(std::mem::offset_of!(Returned, 1) == 24);
    assert!(std::mem::offset_of!(Returned, 2) == 48);
};
