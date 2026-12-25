// MIT. The target slice destructor reads its two vector headers at +24 and +48.
// Fix those offsets in the payload independently of rustc field reordering.
#[repr(C)]
#[derive(Debug)]
pub struct Payload {
    head: [u64; 3],
    data: std::mem::ManuallyDrop<Vec<u8>>,
    items: std::mem::ManuallyDrop<Vec<Item>>,
    tail: u64,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Out>() == size_of::<Payload>());
    assert!(size_of::<Payload>() == 80);
    assert!(offset_of!(Payload, data) == 24);
    assert!(offset_of!(Payload, items) == 48);
    assert!(size_of::<Item>() == 88);
};

// Take both live vectors out before releasing their storage. Their fields now
// contain empty vectors. ManuallyDrop suppresses a second automatic drop.
impl Drop for Out {
    #[inline(never)]
    fn drop(&mut self) {
        use std::mem::{take, ManuallyDrop};
        if let Out::Full(Payload { data, items, .. }) = self {
            let data = ManuallyDrop::into_inner(take(data));
            let items = ManuallyDrop::into_inner(take(items));
            drop((data, items));
        }
    }
}
