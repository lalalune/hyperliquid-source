//! Two parallel passes over a slice of 0x510-byte rows; each row then walks its own map in parallel.
//! Compile-only. The row, its map values and the per-entry work are stand-ins with the observed offsets.
pub mod sweep {
    use indexmap::IndexMap;
    use rayon::prelude::*;

    pub type User = [u8; 20];

    pub struct Mark {
        pub at: u64,
        pub by: User,
    }

    #[repr(C)]
    pub struct Keyed {
        pub body: [u64; 15],
    }

    unsafe extern "Rust" {
        /// The per-entry body belongs to another packet.
        fn ext_visit(value: &mut Keyed, user: User, mark: &Mark);
    }

    pub fn mark_since(value: &mut Keyed, user: User, mark: &Mark) {
        unsafe { ext_visit(value, user, mark) }
    }

    pub fn mark_keyed(map: &mut IndexMap<User, Keyed>, mark: &Mark) {
        map.par_iter_mut().for_each(|(user, value)| mark_since(value, *user, mark));
    }
}

pub mod nest {
    use crate::sweep::*;
    use indexmap::IndexMap;
    use rayon::prelude::*;

    #[repr(C)]
    pub struct Outer {
        pub mark: Mark,
        pub head: [u64; 8],
        pub map: IndexMap<User, Keyed>,
        pub tail: [u64; 141],
    }

    const _: () = assert!(std::mem::size_of::<Outer>() == 0x510);

    pub fn first(rows: &mut [Outer]) {
        rows.par_iter_mut().for_each(|row| mark_keyed(&mut row.map, &row.mark));
    }

    pub fn second(rows: &mut [Outer]) {
        rows.par_iter_mut().for_each(|row| mark_keyed(&mut row.map, &row.mark));
    }
}

#[no_mangle]
pub fn roots() {
    std::hint::black_box(nest::first as fn(_));
    std::hint::black_box(nest::second as fn(_));
}
