// Layout projections for the lookup in the sweep.
// The location of the unwrap below is significant.
#[repr(C)]
pub struct Ch {
    _p0: [u8; 0x50],
    pub pdi: u64,
    _p1: [u8; 0x510 - 0x58],
}

#[repr(C)]
pub struct Item {
    _p: [u8; 0x110],
    pub id: u64,
    _q: u64,
}

#[repr(C)]
pub struct Book {
    pub items: Vec<Item>,
    _p: [u8; 0x200 - 0x18],
}

const _: () = {
    assert!(std::mem::size_of::<Ch>() == 0x510);
    assert!(std::mem::size_of::<Book>() == 0x200);
    assert!(std::mem::size_of::<Item>() == 0x120);
};

#[inline(never)]
pub fn dexreg_sweep<S: Host>(st: &S) {
    let pdis: Vec<u64> = st.chs().iter().map(|c| c.pdi).collect();
    for pdi in pdis {
        let record_entry = st.books().get(pdi as usize).ok_or(L1Error::UnknownPdi);
        let book = record_entry.unwrap();
        for e in book.items.iter() {
            let id = e.id;
            let mut v = Vec::new();
            fill(e, st, &mut v);
            apply(v, id / 10000, st);
        }
    }
}
