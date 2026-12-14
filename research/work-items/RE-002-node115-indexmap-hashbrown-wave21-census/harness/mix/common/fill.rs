// Size filler (harness code only): grows the harness crate's own and alloc::raw_vec / alloc::vec
// codegen units so rustc's small-CGU merging groups indexmap::map with indexmap::map::core.
#[allow(unused_macros)]
macro_rules! vfill {
    ($($n:literal)*) => { $( {
        let mut v: Vec<[u8; $n]> = Vec::with_capacity(core::hint::black_box(1));
        v.push([core::hint::black_box(1u8); $n]);
        v.reserve(core::hint::black_box(9));
        v.insert(0, [core::hint::black_box(2u8); $n]);
        core::hint::black_box(&v);
    } )* };
}
#[allow(unused_macros)]
macro_rules! rfill {
    ($x:ident; $($n:literal)*) => {{
        let mut a = 0u64;
        for (i, v) in $x.iter().enumerate() {
            match i as u32 {
                $( $n => { a = a.rotate_left($n) ^ (*v >> ($n % 63)); } )*
                _ => { a = a.wrapping_add(*v); }
            }
        }
        a
    }};
}
