//! The child peers status task of node #115 and unrelated users of the same map.
unsafe extern "Rust" {
    fn release(p: *mut u8, kind: u32);
    fn opaque(p: *const u8);
}

/// Unrelated functions. They only decide which functions share a codegen unit.
macro_rules! filler {
    ($($name:ident $n:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &mut Vec<String>, b: u64) -> String {
            let mut out = format!("{}-{:?}", $n, a);
            for (i, x) in a.iter_mut().enumerate() {
                if x.len() as u64 > b + $n { x.push_str(&format!("{i}/{b}")); } else { out.push_str(x); }
            }
            a.sort();
            a.push(format!("{b}{out}"));
            out
        }
    )* };
}

pub mod gossip_rpc;
pub mod maps;

#[cfg(feature = "compare")]
pub mod users {
    filler!(u0 33 u1 34 u2 35 u3 36 u4 37 u5 38 u6 39 u7 40 u8 41 u9 42 u10 43 u11 44 u12 45 u13 46 u14 47 u15 48 u16 49 u17 50 u18 51 u19 52);
}
