#[derive(De)]
#[repr(C)]
pub struct ClearinghouseLayout {
    names: Vec<(String, u64)>,
    other: [u64; 3],
    first_map: L1Map<u64, String>,
    opaque: u64,
    middle: [[u64; 10]; 10],
    kind: Option<String>,
    before_state: [u64; 15],
    state: Option<L1Map<[u8; 20], Option<(bool, u8)>>>,
    before_schema: [u64; 15],
    schema: Box<String>,
    tail: [u64; 13],
}
const _: () = assert!(std::mem::size_of::<ClearinghouseLayout>() == 0x510);
const _: () = {
    assert!(std::mem::offset_of!(ClearinghouseLayout, first_map) == 0x30);
    assert!(std::mem::offset_of!(ClearinghouseLayout, kind) == 0x378);
    assert!(std::mem::offset_of!(ClearinghouseLayout, state) == 0x408);
    assert!(std::mem::offset_of!(ClearinghouseLayout, schema) == 0x4a0);
};
