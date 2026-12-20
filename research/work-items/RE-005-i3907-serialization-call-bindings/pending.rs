// Ownership state before the allocator receives the envelope.
#[repr(C)]
struct Pending {
    strong: std::sync::atomic::AtomicUsize,
    weak: std::sync::atomic::AtomicUsize,
    data: Envelope,
}

const _: () = {
    assert!(std::mem::offset_of!(Block, 1) == 0x18);
    assert!(size_of::<Block>() == 0x178);
    assert!(size_of::<Option<(Block, Qc)>>() == 0x1e0);
    assert!(std::mem::offset_of!(Envelope, 1) == 0x178);
    assert!(size_of::<Envelope>() == 0x358);
    assert!(std::mem::offset_of!(Pending, data) == 16);
    assert!(std::mem::offset_of!(Pending, data.0 .1) == 0x28);
    assert!(std::mem::offset_of!(Pending, data.1) == 0x188);
    assert!(std::mem::align_of::<Pending>() == 8);
    assert!(size_of::<Pending>() == 0x368);
};

#[no_mangle]
pub fn retain_pending() {
    std::hint::black_box(std::ptr::drop_in_place::<Pending> as *const ());
}
