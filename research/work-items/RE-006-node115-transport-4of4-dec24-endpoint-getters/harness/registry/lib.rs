//! Counters per peer endpoint, in the modules that the panic Locations of #115 name.
//! With the feature `exported` the modules are public; that is the control.
macro_rules! modules {
    ($($name:ident),*) => {$(
        #[cfg(not(feature = "exported"))]
        mod $name;
        #[cfg(feature = "exported")]
        pub mod $name;
    )*};
}
modules!(keys, lz4_stats, traffic_recorder, tcp_stream);

/// Unrelated functions; they only set how the functions are spread over the codegen units.
mod pad { #[inline(never)] pub fn f<const N: usize>(n: usize, a: &[[u32; N]], y: [u32; N]) -> (Vec<[u32; N]>, Vec<[u32; N]>) { let mut v = vec![y; n]; v.extend_from_slice(a); v.insert(n / 2, a[0]); v.swap_remove(n / 3); v.resize(n * 2, y); let w = v.split_off(n); v.truncate(n); (v, w) }
#[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const (), f::<11> as *const (), f::<12> as *const ()] as [*const (); 12]); } }

/// Roots for the program; never executed.
pub fn keep() {
    pad::keep();
    std::hint::black_box(tcp_stream::Stream::new as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<tcp_stream::Stream> as *const ());
}
