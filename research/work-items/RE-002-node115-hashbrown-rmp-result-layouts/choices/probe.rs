#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Failure = rmp_serde::decode::Error;

fn retain<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<Result<T, Failure>> as unsafe fn(_));
}

macro_rules! probes {
    ($type:ident, $($arm:ident),+) => {{
        #[repr(u32)]
        enum $type {
            First(Vec<String>, String),
            $($arm(String, Vec<String>)),+
        }
        retain::<$type>();
    }};
}

#[inline(never)]
fn erase<T: std::error::Error + 'static>(v: &T) -> &dyn std::error::Error { v }

fn main() {
    use std::hint::black_box;
    #[cfg(err)]
    black_box(erase::<std::io::Error> as fn(&std::io::Error) -> &dyn std::error::Error);
    #[cfg(vec)]
    black_box(std::mem::drop as fn(Vec<std::io::Error>));
    #[cfg(boxed)]
    black_box(std::mem::drop as fn(Box<dyn std::error::Error + Send + Sync>));
    #[cfg(rmp)]
    black_box(erase::<Failure> as fn(&Failure) -> &dyn std::error::Error);
    #[cfg(all)]
    black_box(std::io::Error::other as fn(String) -> std::io::Error);
    #[cfg(all)]
    black_box(std::mem::drop as fn(std::io::Error));
    #[cfg(all)]
    black_box(erase::<std::io::Error> as fn(&std::io::Error) -> &dyn std::error::Error);

    probes!(Choice02, A);
    probes!(Choice03, A, B);
    probes!(Choice04, A, B, C);
    probes!(Choice05, A, B, C, D);
    probes!(Choice06, A, B, C, D, E);
    probes!(Choice07, A, B, C, D, E, F);
    probes!(Choice08, A, B, C, D, E, F, G);
    probes!(Choice09, A, B, C, D, E, F, G, H);
    probes!(Choice10, A, B, C, D, E, F, G, H, I);
    probes!(Choice11, A, B, C, D, E, F, G, H, I, J);
    probes!(Choice12, A, B, C, D, E, F, G, H, I, J, K);
    probes!(Choice13, A, B, C, D, E, F, G, H, I, J, K, L);
    probes!(Choice14, A, B, C, D, E, F, G, H, I, J, K, L, M);
    probes!(Choice15, A, B, C, D, E, F, G, H, I, J, K, L, M, N);
    probes!(Choice16, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O);
    probes!(Choice17, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P);
    probes!(Choice18, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q);
    probes!(Choice19, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R);
    probes!(Choice20, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S);
    probes!(Choice21, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T);
    probes!(Choice22, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U);
    probes!(Choice23, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V);
    probes!(Choice24, A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W);
}
