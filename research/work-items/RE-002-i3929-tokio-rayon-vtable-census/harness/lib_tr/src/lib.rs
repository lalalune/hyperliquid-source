#![forbid(unsafe_code)]
use rayon::prelude::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Big<const K: usize>(pub [u64; K]);
impl<const K: usize> Default for Big<K> {
    fn default() -> Self { Self([0; K]) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(align(16))]
pub struct Big16<const K: usize>(pub [u64; K]);
impl<const K: usize> Default for Big16<K> {
    fn default() -> Self { Self([0; K]) }
}

#[derive(Clone)]
pub struct DropVal<const K: usize>(pub [u64; K], pub Vec<u8>);
impl<const K: usize> Default for DropVal<K> {
    fn default() -> Self { Self([0; K], Vec::new()) }
}

#[inline(never)]
fn opaque_produce<T: Default>(x: u64) -> T {
    std::hint::black_box(x);
    T::default()
}

#[inline(never)]
fn opaque_poll<T: Default>(x: u64) -> Poll<T> {
    if std::hint::black_box(x) == 0 {
        Poll::Ready(T::default())
    } else {
        Poll::Pending
    }
}

#[inline(never)]
fn opaque_res<T: Default>(x: u64) -> Result<T, String> {
    if std::hint::black_box(x) == 0 {
        Ok(T::default())
    } else {
        Err(String::new())
    }
}

#[inline(never)]
fn opaque_poll_res<T: Default>(x: u64) -> Poll<Result<T, String>> {
    if std::hint::black_box(x) == 0 {
        Poll::Ready(opaque_res::<T>(x))
    } else {
        Poll::Pending
    }
}

pub struct CopyFut<const N: usize, O> {
    pub state: [u64; N],
    pub _o: core::marker::PhantomData<O>,
}
impl<const N: usize, O: Default + Unpin> Future for CopyFut<N, O> {
    type Output = O;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<O> {
        self.state[0] = self.state[0].wrapping_add(1);
        opaque_poll::<O>(self.state[0])
    }
}

pub struct CopyFut1<const N: usize, O> {
    pub state: [u8; N],
    pub _o: core::marker::PhantomData<O>,
}
impl<const N: usize, O: Default + Unpin> Future for CopyFut1<N, O> {
    type Output = O;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<O> {
        if N > 0 { self.state[0] = self.state[0].wrapping_add(1); }
        opaque_poll::<O>(N as u64)
    }
}

pub struct DropFut<const N: usize, O> {
    pub state: [u64; N],
    pub buf: Vec<u8>,
    pub _o: core::marker::PhantomData<O>,
}
impl<const N: usize, O: Default + Unpin> Future for DropFut<N, O> {
    type Output = O;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<O> {
        let v = self.state[0];
        self.buf.push(v as u8);
        opaque_poll::<O>(v)
    }
}

pub struct ResFut<const N: usize, O> {
    pub state: [u64; N],
    pub buf: Vec<u8>,
    pub _o: core::marker::PhantomData<O>,
}
impl<const N: usize, O: Default + Unpin> Future for ResFut<N, O> {
    type Output = Result<O, String>;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let v = self.state[0];
        self.buf.push(v as u8);
        opaque_poll_res::<O>(v)
    }
}

#[inline(never)]
fn spawn_both<F: Future + Send + 'static>(
    rt_mt: &tokio::runtime::Runtime,
    rt_ct: &tokio::runtime::Runtime,
    f1: F,
    f2: F,
    f3: F,
    f4: F,
) where
    F::Output: Send + 'static,
{
    let h1 = rt_mt.spawn(f1);
    let a1 = h1.abort_handle();
    a1.abort();
    drop(a1);
    drop(h1);
    let h2 = rt_mt.spawn(f2);
    let _ = std::hint::black_box(rt_mt.block_on(h2));

    let h3 = rt_ct.spawn(f3);
    let a3 = h3.abort_handle();
    a3.abort();
    drop(a3);
    drop(h3);
    let h4 = rt_ct.spawn(f4);
    let _ = std::hint::black_box(rt_ct.block_on(h4));
}

#[inline(never)]
fn bip_call<R: Default + 'static>(x: u64) -> R {
    tokio::task::block_in_place(|| opaque_produce::<R>(x))
}

#[inline(never)]
fn bip_call_res<R: Default + 'static>(x: u64) -> Result<R, String> {
    tokio::task::block_in_place(|| opaque_res::<R>(x))
}

#[inline(never)]
fn spawn_blocking_pair<R: Default + Send + 'static>(
    rt_mt: &tokio::runtime::Runtime,
    rt_ct: &tokio::runtime::Runtime,
    x: u64,
) {
    let h1 = rt_mt.spawn_blocking(move || opaque_produce::<R>(x));
    let _ = std::hint::black_box(rt_mt.block_on(h1));
    let h2 = rt_ct.spawn_blocking(move || opaque_produce::<R>(x));
    let _ = std::hint::black_box(rt_ct.block_on(h2));
}

macro_rules! matrix_tokio {
    ($mt:expr, $ct:expr, $out:ty, $($n:expr),+) => {
        $(
            spawn_both(
                $mt, $ct,
                CopyFut::<$n, $out> { state: [0; $n], _o: core::marker::PhantomData },
                CopyFut::<$n, $out> { state: [0; $n], _o: core::marker::PhantomData },
                CopyFut::<$n, $out> { state: [0; $n], _o: core::marker::PhantomData },
                CopyFut::<$n, $out> { state: [0; $n], _o: core::marker::PhantomData },
            );
            spawn_both(
                $mt, $ct,
                DropFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                DropFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                DropFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                DropFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
            );
        )+
    };
}

macro_rules! matrix_res_tokio {
    ($mt:expr, $ct:expr, $out:ty, $($n:expr),+) => {
        $(
            spawn_both(
                $mt, $ct,
                ResFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                ResFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                ResFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
                ResFut::<$n, $out> { state: [0; $n], buf: Vec::new(), _o: core::marker::PhantomData },
            );
        )+
    };
}

pub fn exercise_tokio() {
    let rt_mt = tokio::runtime::Builder::new_multi_thread().enable_time().build().unwrap();
    let rt_ct = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();

    // Small & large trailer offsets (disp8 <= 127 vs disp32 >= 128) across Copy & Drop futures/outputs
    matrix_tokio!(&rt_mt, &rt_ct, (), 1, 2, 4, 8, 12, 16, 24, 32, 64);
    matrix_tokio!(&rt_mt, &rt_ct, bool, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, u32, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, u64, 1, 4, 16, 32);
    matrix_tokio!(&rt_mt, &rt_ct, Big<2>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Big<3>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Big<4>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Big<8>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Big16<2>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Vec<u8>, 1, 4, 16, 32);
    matrix_tokio!(&rt_mt, &rt_ct, String, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Option<u64>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, Option<Vec<u8>>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, DropVal<2>, 1, 4, 16);
    matrix_tokio!(&rt_mt, &rt_ct, DropVal<4>, 1, 4, 16);

    matrix_res_tokio!(&rt_mt, &rt_ct, (), 1, 4, 16, 32);
    matrix_res_tokio!(&rt_mt, &rt_ct, u64, 1, 4, 16);
    matrix_res_tokio!(&rt_mt, &rt_ct, Vec<u8>, 1, 4, 16);
    matrix_res_tokio!(&rt_mt, &rt_ct, String, 1, 4, 16);
    matrix_res_tokio!(&rt_mt, &rt_ct, Big<4>, 1, 4, 16);

    // Byte-aligned futures
    spawn_both(
        &rt_mt, &rt_ct,
        CopyFut1::<1, ()> { state: [0; 1], _o: core::marker::PhantomData },
        CopyFut1::<1, ()> { state: [0; 1], _o: core::marker::PhantomData },
        CopyFut1::<1, ()> { state: [0; 1], _o: core::marker::PhantomData },
        CopyFut1::<1, ()> { state: [0; 1], _o: core::marker::PhantomData },
    );
    spawn_both(
        &rt_mt, &rt_ct,
        CopyFut1::<16, u64> { state: [0; 16], _o: core::marker::PhantomData },
        CopyFut1::<16, u64> { state: [0; 16], _o: core::marker::PhantomData },
        CopyFut1::<16, u64> { state: [0; 16], _o: core::marker::PhantomData },
        CopyFut1::<16, u64> { state: [0; 16], _o: core::marker::PhantomData },
    );

    // Boxed dyn Future
    for _ in 0..1 {
        let mk = || -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(CopyFut::<2, ()> { state: [0; 2], _o: core::marker::PhantomData })
        };
        spawn_both(&rt_mt, &rt_ct, mk(), mk(), mk(), mk());
        let mk2 = || -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
            Box::pin(ResFut::<2, ()> { state: [0; 2], buf: Vec::new(), _o: core::marker::PhantomData })
        };
        spawn_both(&rt_mt, &rt_ct, mk2(), mk2(), mk2(), mk2());
    }

    // block_in_place & spawn_blocking
    let x = std::hint::black_box(1u64);
    std::hint::black_box(bip_call::<()>(x));
    std::hint::black_box(bip_call::<bool>(x));
    std::hint::black_box(bip_call::<u32>(x));
    std::hint::black_box(bip_call::<u64>(x));
    std::hint::black_box(bip_call::<Big<2>>(x));
    std::hint::black_box(bip_call::<Big<3>>(x));
    std::hint::black_box(bip_call::<Big<4>>(x));
    std::hint::black_box(bip_call::<Big<8>>(x));
    std::hint::black_box(bip_call::<Option<u64>>(x));
    std::hint::black_box(bip_call::<Option<Vec<u8>>>(x));
    std::hint::black_box(bip_call::<Vec<u8>>(x));
    std::hint::black_box(bip_call::<String>(x));
    std::hint::black_box(bip_call::<DropVal<2>>(x));
    let _ = std::hint::black_box(bip_call_res::<()>(x));
    let _ = std::hint::black_box(bip_call_res::<u64>(x));
    let _ = std::hint::black_box(bip_call_res::<Vec<u8>>(x));
    let _ = std::hint::black_box(bip_call_res::<String>(x));

    spawn_blocking_pair::<()>(&rt_mt, &rt_ct, x);
    spawn_blocking_pair::<u64>(&rt_mt, &rt_ct, x);
    spawn_blocking_pair::<Vec<u8>>(&rt_mt, &rt_ct, x);
    spawn_blocking_pair::<String>(&rt_mt, &rt_ct, x);
    spawn_blocking_pair::<Big<4>>(&rt_mt, &rt_ct, x);
    spawn_blocking_pair::<DropVal<2>>(&rt_mt, &rt_ct, x);
}

#[inline(never)]
fn opaque_map<T, U: Default>(x: &T) -> U {
    std::hint::black_box(x);
    U::default()
}

#[inline(never)]
fn opaque_fmap<T, U: Default>(x: &T) -> Option<U> {
    std::hint::black_box(x);
    Some(U::default())
}

#[inline(never)]
fn opaque_try<T>(x: &T) -> Result<(), String> {
    std::hint::black_box(x);
    Ok(())
}

#[inline(never)]
fn exercise_rayon_copy<T: Send + Sync + Copy + Default + Ord>(xs: &mut [T]) {
    let v1: Vec<T> = xs.par_iter().map(|x| opaque_map::<T, T>(x)).collect();
    std::hint::black_box(v1);
    let v2: Vec<T> = xs.par_iter().filter_map(|x| opaque_fmap::<T, T>(x)).collect();
    std::hint::black_box(v2);
    let _ = std::hint::black_box(xs.par_iter().try_for_each(|x| opaque_try(x)));
    xs.par_iter_mut().for_each(|x| { *x = opaque_map::<T, T>(x); });
    xs.par_sort();
    xs.par_sort_unstable();
    let v3: Vec<T> = xs.to_vec().into_par_iter().map(|x| opaque_map::<T, T>(&x)).collect();
    std::hint::black_box(v3);
    let (a, b) = rayon_core::join(|| opaque_produce::<T>(1), || opaque_produce::<T>(2));
    std::hint::black_box((a, b));
    let (c, d) = rayon_core::join_context(|_| opaque_produce::<T>(1), |_| opaque_produce::<T>(2));
    std::hint::black_box((c, d));
}

#[inline(never)]
fn exercise_rayon_drop<T: Send + Sync + Default>(xs: &mut [T]) {
    let v1: Vec<T> = xs.par_iter().map(|x| opaque_map::<T, T>(x)).collect();
    std::hint::black_box(v1);
    let v2: Vec<T> = xs.par_iter().filter_map(|x| opaque_fmap::<T, T>(x)).collect();
    std::hint::black_box(v2);
    let _ = std::hint::black_box(xs.par_iter().try_for_each(|x| opaque_try(x)));
    xs.par_iter_mut().for_each(|x| { *x = opaque_map::<T, T>(x); });
    let (a, b) = rayon_core::join(|| opaque_produce::<T>(1), || opaque_produce::<T>(2));
    std::hint::black_box((a, b));
    let (c, d) = rayon_core::join_context(|_| opaque_produce::<T>(1), |_| opaque_produce::<T>(2));
    std::hint::black_box((c, d));
}

pub fn exercise_rayon() {
    let mut a8 = vec![0u8; 8];
    exercise_rayon_copy(&mut a8);
    let mut a32 = vec![0u32; 8];
    exercise_rayon_copy(&mut a32);
    let mut a64 = vec![0u64; 8];
    exercise_rayon_copy(&mut a64);
    let mut b2 = vec![Big::<2>::default(); 8];
    exercise_rayon_copy(&mut b2);
    let mut b3 = vec![Big::<3>::default(); 8];
    exercise_rayon_copy(&mut b3);
    let mut b4 = vec![Big::<4>::default(); 8];
    exercise_rayon_copy(&mut b4);
    let mut b8 = vec![Big::<8>::default(); 8];
    exercise_rayon_copy(&mut b8);
    let mut b16 = vec![Big16::<2>::default(); 8];
    exercise_rayon_copy(&mut b16);

    let mut d0: Vec<Vec<u8>> = vec![Vec::new(); 8];
    exercise_rayon_drop(&mut d0);
    let mut d1: Vec<String> = vec![String::new(); 8];
    exercise_rayon_drop(&mut d1);
    let mut d2: Vec<DropVal<2>> = vec![DropVal::default(); 8];
    exercise_rayon_drop(&mut d2);
    let mut d4: Vec<DropVal<4>> = vec![DropVal::default(); 8];
    exercise_rayon_drop(&mut d4);

    // Extra join return types ((), Result, Option)
    let _ = std::hint::black_box(rayon_core::join(|| opaque_produce::<()>(1), || opaque_produce::<()>(2)));
    let _ = std::hint::black_box(rayon_core::join(|| opaque_res::<()>(1), || opaque_res::<()>(2)));
    let _ = std::hint::black_box(rayon_core::join(|| opaque_res::<u64>(1), || opaque_res::<u64>(2)));
    let _ = std::hint::black_box(rayon_core::join(|| opaque_res::<Vec<u8>>(1), || opaque_res::<Vec<u8>>(2)));
    let _ = std::hint::black_box(rayon_core::join(|| opaque_produce::<Option<u64>>(1), || opaque_produce::<Option<u64>>(2)));
    let _ = std::hint::black_box(rayon_core::join(|| opaque_produce::<Option<Vec<u8>>>(1), || opaque_produce::<Option<Vec<u8>>>(2)));

    rayon_core::scope(|s| {
        s.spawn(|_| { std::hint::black_box(opaque_produce::<u64>(1)); });
        s.spawn(|_| { std::hint::black_box(opaque_produce::<Vec<u8>>(2)); });
    });
}

pub fn exercise_all() {
    exercise_tokio();
    exercise_rayon();
}
