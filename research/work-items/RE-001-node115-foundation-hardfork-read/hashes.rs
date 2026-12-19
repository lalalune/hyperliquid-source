
// 0x5647720: 128-byte result whose first word carries the Option niche and whose
// payload drop frees two byte buffers at +0 and +24 (0x5637a00). Layout stand-in.
#[repr(C)]
pub struct Hashes {
    state: Vec<u8>,
    extra: Vec<u8>,
    word: u64,
    height: u64,
    left: [u8; 32],
    right: [u8; 32],
}
reader!(
    hashes,
    hashes_mode,
    Option<Hashes>,
    Some(Hashes {
        state: Vec::new(),
        extra: Vec::new(),
        word: 0,
        height: 0,
        left: [0; 32],
        right: [0; 32],
    })
);

// A second owner of the payload, as 0x54449e9/0x5444c9d are for 0x5637a00 in the
// node, keeps drop_in_place::<Hashes> out of line.
#[inline(never)]
pub fn sink(a: Hashes, b: Hashes) {
    std::hint::black_box((&a, &b));
}

pub fn retain_hashes() {
    retain_readers();
    std::hint::black_box(hashes as *const ());
    std::hint::black_box(hashes_mode as *const ());
    std::hint::black_box(sink as *const ());
}
