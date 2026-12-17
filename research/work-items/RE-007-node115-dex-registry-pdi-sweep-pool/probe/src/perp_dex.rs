// The location of the unwrap below is significant.
#[repr(C)]
pub struct Ch {
    _p0: [u8; 0x50],
    pub pdi: u64,
    _p1: [u8; 0x510 - 0x58],
}

pub struct Sub {
    pub x: u64,
}

pub struct Pool {
    pub x: u64,
}

#[repr(C)]
pub struct Book {
    _p: [u8; 0x188],
    pub sub: Sub,
    _q: [u8; 0x200 - 0x190],
}

const _: () = {
    assert!(std::mem::size_of::<Ch>() == 0x510);
    assert!(std::mem::size_of::<Book>() == 0x200);
};

#[inline(never)]
pub fn dexreg_sweep_pool<S: Host>(st: &S) {
    let pdis: Vec<u64> = st.chs().iter().map(|c| c.pdi).collect();
    for pdi in pdis {
        let record_entry = st.books().get(pdi as usize).ok_or(L1Error::UnknownPdi);
        let book = record_entry.unwrap();
        let mut v = Vec::new();
        fill_sub(&book.sub, st, &mut v);
        apply(v, pdi, st);
    }
    let mut w = Vec::new();
    fill_pool(st.pool(), st, &mut w);
    apply2(w, st);
}
