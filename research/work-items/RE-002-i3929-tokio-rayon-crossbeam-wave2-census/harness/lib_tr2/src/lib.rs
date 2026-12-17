#![forbid(unsafe_code)]
#![allow(dead_code)]
use crossbeam_deque::{Injector, Worker};
use rayon::prelude::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::runtime::Builder;
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex, RwLock};
use tokio::task::LocalSet;

// Opaque Copy & Drop payloads across sizes 8..256 B
#[derive(Clone, Copy)]
pub struct PayCopy<const N: usize>(pub [u64; N]);
pub struct PayDrop<const N: usize> {
    pub s: String,
    pub p: [u64; N],
}
impl<const N: usize> Clone for PayDrop<N> {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self { s: self.s.clone(), p: self.p }
    }
}
impl<const N: usize> PayCopy<N> {
    #[inline(never)]
    fn make() -> Self {
        Self([0u64; N])
    }
}
impl<const N: usize> PayDrop<N> {
    #[inline(never)]
    fn make() -> Self {
        Self { s: String::new(), p: [0u64; N] }
    }
}

pub trait Mk {
    fn mk() -> Self;
}
impl Mk for () { fn mk() -> Self {} }
impl Mk for bool { fn mk() -> Self { false } }
impl Mk for u64 { fn mk() -> Self { 0 } }
impl Mk for (u64, u64) { fn mk() -> Self { (0, 0) } }
impl Mk for String { fn mk() -> Self { String::new() } }
impl<T> Mk for Vec<T> { fn mk() -> Self { Vec::new() } }
impl<T> Mk for Option<T> { fn mk() -> Self { None } }
impl<T: Mk, E> Mk for Result<T, E> { fn mk() -> Self { Ok(T::mk()) } }

// Natural unwinding Future with configurable state size S and output type O
pub struct FutCopy<const S: usize, O> {
    state: [u64; S],
    _m: std::marker::PhantomData<fn() -> O>,
}
impl<const S: usize, O> Unpin for FutCopy<S, O> {}
impl<const S: usize, O: Mk> Future for FutCopy<S, O> {
    type Output = O;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let w = std::hint::black_box(&mut self.state);
        if w.first().copied().unwrap_or(0) == 0xdead_beef_cafe_0001 {
            panic!("fut_copy");
        }
        if std::hint::black_box(false) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(O::mk())
        }
    }
}

pub struct FutDrop<const S: usize, O> {
    s: String,
    state: [u64; S],
    _m: std::marker::PhantomData<fn() -> O>,
}
impl<const S: usize, O> Unpin for FutDrop<S, O> {}
impl<const S: usize, O: Mk> Future for FutDrop<S, O> {
    type Output = O;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let l = std::hint::black_box(self.s.len());
        if l == 0x7fff_ffff {
            panic!("fut_drop");
        }
        if std::hint::black_box(false) {
            self.state[0] = l as u64;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(O::mk())
        }
    }
}

pub struct OutCopy<const N: usize>([u64; N]);
impl<const N: usize> Mk for OutCopy<N> { fn mk() -> Self { Self([0; N]) } }
pub struct OutDrop<const N: usize> {
    s: String,
    p: [u64; N],
}
impl<const N: usize> Mk for OutDrop<N> { fn mk() -> Self { Self { s: String::new(), p: [0; N] } } }

fn spawn_all_schedulers<const S: usize, O: Mk + Send + 'static>(
    mt: &tokio::runtime::Runtime,
    ct: &tokio::runtime::Runtime,
    ls: &LocalSet,
) {
    let f1 = FutCopy::<S, O> { state: [0; S], _m: std::marker::PhantomData };
    let f2 = FutCopy::<S, O> { state: [0; S], _m: std::marker::PhantomData };
    let f3 = FutCopy::<S, O> { state: [0; S], _m: std::marker::PhantomData };
    let f4 = FutCopy::<S, O> { state: [0; S], _m: std::marker::PhantomData };
    let d1 = FutDrop::<S, O> { s: String::new(), state: [0; S], _m: std::marker::PhantomData };
    let d2 = FutDrop::<S, O> { s: String::new(), state: [0; S], _m: std::marker::PhantomData };
    let d3 = FutDrop::<S, O> { s: String::new(), state: [0; S], _m: std::marker::PhantomData };
    let d4 = FutDrop::<S, O> { s: String::new(), state: [0; S], _m: std::marker::PhantomData };

    let j1 = mt.spawn(f1);
    let j2 = ct.spawn(f2);
    let j3 = ls.spawn_local(f3);
    let j4 = mt.spawn(d1);
    let j5 = ct.spawn(d2);
    let j6 = ls.spawn_local(d3);
    if std::hint::black_box(false) {
        let _ = std::hint::black_box(mt.block_on(f4));
        let _ = std::hint::black_box(ct.block_on(d4));
        let _ = std::hint::black_box(mt.block_on(j1));
        let _ = std::hint::black_box(ct.block_on(j2));
        let _ = std::hint::black_box(ct.block_on(j3));
        let _ = std::hint::black_box(mt.block_on(j4));
        let _ = std::hint::black_box(ct.block_on(j5));
        let _ = std::hint::black_box(ct.block_on(j6));
    }
    let st = [0u64; S];
    let jb1 = mt.spawn_blocking(move || -> O {
        std::hint::black_box(st);
        if std::hint::black_box(false) { panic!("sb1"); }
        O::mk()
    });
    let st2 = (String::new(), [0u64; S]);
    let jb2 = ct.spawn_blocking(move || -> O {
        std::hint::black_box(&st2);
        if std::hint::black_box(false) { panic!("sb2"); }
        O::mk()
    });
    std::hint::black_box((jb1, jb2));
}

fn ex_tokio_channels<T: Send + Clone + 'static>(val: T, mt: &tokio::runtime::Runtime) {
    let (tx, mut rx) = mpsc::channel::<T>(16);
    let (utx, mut urx) = mpsc::unbounded_channel::<T>();
    let (otx, orx) = oneshot::channel::<T>();
    let (btx, mut brx) = broadcast::channel::<T>(16);
    let (wtx, mut wrx) = watch::channel::<T>(val.clone());
    let mu = Arc::new(Mutex::new(val.clone()));
    let rw = Arc::new(RwLock::new(val.clone()));
    if std::hint::black_box(false) {
        mt.block_on(async move {
            let _ = tx.send(val.clone()).await;
            let _ = std::hint::black_box(rx.recv().await);
            let _ = utx.send(val.clone());
            let _ = std::hint::black_box(urx.recv().await);
            let _ = otx.send(val.clone());
            let _ = std::hint::black_box(orx.await);
            let _ = btx.send(val.clone());
            let _ = std::hint::black_box(brx.recv().await);
            let _ = wtx.send(val);
            let _ = std::hint::black_box(wrx.changed().await);
            let _g1 = mu.lock().await;
            let _g2 = rw.read().await;
            let _g3 = rw.write().await;
        });
    }
}

#[inline(never)]
fn work_copy<const S: usize, R: Mk>(s: [u64; S]) -> R {
    if std::hint::black_box(s.first().copied().unwrap_or(0)) == 0xdead_beef {
        panic!("wc");
    }
    R::mk()
}

#[inline(never)]
fn work_drop<const S: usize, R: Mk>(s: String, p: [u64; S]) -> R {
    if std::hint::black_box(s.len() + p.len()) == 0x7fff_ffff {
        panic!("wd");
    }
    R::mk()
}

fn ex_rayon_jobs<const S: usize, R: Mk + Send + 'static>() {
    let a = [0u64; S];
    let b = [1u64; S];
    let (r1, r2) = rayon::join(move || work_copy::<S, R>(a), move || work_copy::<S, R>(b));
    let (r3, r4) = rayon_core::join_context(
        move |_| work_drop::<S, R>(String::new(), [0; S]),
        move |_| work_drop::<S, R>(String::new(), [1; S]),
    );
    rayon::scope(|sc| {
        sc.spawn(move |_| {
            let _ = std::hint::black_box(work_copy::<S, R>([0; S]));
        });
        sc.spawn(move |_| {
            let _ = std::hint::black_box(work_drop::<S, R>(String::new(), [0; S]));
        });
    });
    rayon::spawn(move || {
        let _ = std::hint::black_box(work_copy::<S, R>([0; S]));
    });
    std::hint::black_box((r1, r2, r3, r4));
}

fn ex_rayon_iter_copy<const N: usize>(v: &mut Vec<PayCopy<N>>) {
    let c1: Vec<PayCopy<N>> = v.par_iter().map(|x| {
        if std::hint::black_box(x.0[0]) == 0xdead { panic!("ic"); }
        *x
    }).collect();
    let c2: Vec<PayCopy<N>> = v.par_iter().filter_map(|x| {
        if std::hint::black_box(x.0[0]) == 1 { Some(*x) } else { None }
    }).collect();
    v.par_iter_mut().for_each(|x| {
        x.0[0] = std::hint::black_box(x.0[0].wrapping_add(1));
    });
    let _ = std::hint::black_box(v.par_chunks(4).map(|ch| ch.len()).sum::<usize>());
    v.par_chunks_mut(4).for_each(|ch| {
        if let Some(f) = ch.first_mut() { f.0[0] ^= 1; }
    });
    let _ = std::hint::black_box(v.par_iter().any(|x| std::hint::black_box(x.0[0]) == 7));
    let _ = std::hint::black_box(v.par_iter().find_any(|x| std::hint::black_box(x.0[0]) == 8));
    let r: Result<(), u64> = v.par_iter().try_for_each(|x| {
        if std::hint::black_box(x.0[0]) == 9 { Err(1) } else { Ok(()) }
    });
    v.par_sort_unstable_by_key(|x| std::hint::black_box(x.0[0]));
    let c3: Vec<PayCopy<N>> = c1.into_par_iter().map(|x| std::hint::black_box(x)).collect();
    std::hint::black_box((c2, c3, r));
}

fn ex_rayon_iter_drop<const N: usize>(v: &mut Vec<PayDrop<N>>) {
    let c1: Vec<PayDrop<N>> = v.par_iter().map(|x| {
        if std::hint::black_box(x.s.len()) == 0xdead { panic!("id"); }
        x.clone()
    }).collect();
    let c2: Vec<PayDrop<N>> = v.par_iter().filter_map(|x| {
        if std::hint::black_box(x.s.len()) == 1 { Some(x.clone()) } else { None }
    }).collect();
    v.par_iter_mut().for_each(|x| {
        x.s.push('a');
    });
    let _ = std::hint::black_box(v.par_chunks(4).map(|ch| ch.len()).sum::<usize>());
    let r: Result<(), String> = v.par_iter().try_for_each(|x| {
        if std::hint::black_box(x.s.len()) == 9 { Err(x.s.clone()) } else { Ok(()) }
    });
    let c3: Vec<PayDrop<N>> = c1.into_par_iter().map(|x| std::hint::black_box(x)).collect();
    std::hint::black_box((c2, c3, r));
}

fn ex_crossbeam<T: Send + 'static>(val: T, val2: T) {
    let w = Worker::<T>::new_fifo();
    let s = w.stealer();
    let inj = Injector::<T>::new();
    w.push(val);
    inj.push(val2);
    let _ = std::hint::black_box(w.pop());
    let _ = std::hint::black_box(s.steal());
    let _ = std::hint::black_box(s.steal_batch(&w));
    let _ = std::hint::black_box(s.steal_batch_and_pop(&w));
    let _ = std::hint::black_box(inj.steal());
    let _ = std::hint::black_box(inj.steal_batch(&w));
    let _ = std::hint::black_box(inj.steal_batch_and_pop(&w));
}

pub fn exercise_all() {
    if std::hint::black_box(true) {
        return;
    }
    let mt = Builder::new_multi_thread().enable_all().build().unwrap();
    let ct = Builder::new_current_thread().enable_all().build().unwrap();
    let ls = LocalSet::new();

    // Tokio schedulers (multi_thread + current_thread + LocalSet + spawn_blocking)
    spawn_all_schedulers::<1, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<2, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<6, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<8, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<12, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<16, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<24, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<32, ()>(&mt, &ct, &ls);
    spawn_all_schedulers::<48, ()>(&mt, &ct, &ls);

    spawn_all_schedulers::<2, bool>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, u64>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, (u64, u64)>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, String>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, Vec<u8>>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, Option<u64>>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, OutCopy<4>>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, OutCopy<8>>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, OutDrop<2>>(&mt, &ct, &ls);
    spawn_all_schedulers::<4, OutDrop<6>>(&mt, &ct, &ls);
    spawn_all_schedulers::<8, Result<(), String>>(&mt, &ct, &ls);
    spawn_all_schedulers::<8, Result<u64, String>>(&mt, &ct, &ls);
    spawn_all_schedulers::<16, Result<OutDrop<4>, String>>(&mt, &ct, &ls);

    // Tokio channels across payload sizes
    ex_tokio_channels(PayCopy::<1>::make(), &mt);
    ex_tokio_channels(PayCopy::<2>::make(), &mt);
    ex_tokio_channels(PayCopy::<4>::make(), &mt);
    ex_tokio_channels(PayCopy::<6>::make(), &mt);
    ex_tokio_channels(PayCopy::<8>::make(), &mt);
    ex_tokio_channels(PayCopy::<12>::make(), &mt);
    ex_tokio_channels(PayCopy::<16>::make(), &mt);
    ex_tokio_channels(PayCopy::<24>::make(), &mt);
    ex_tokio_channels(PayCopy::<32>::make(), &mt);
    ex_tokio_channels(PayDrop::<1>::make(), &mt);
    ex_tokio_channels(PayDrop::<2>::make(), &mt);
    ex_tokio_channels(PayDrop::<4>::make(), &mt);
    ex_tokio_channels(PayDrop::<8>::make(), &mt);
    ex_tokio_channels(PayDrop::<16>::make(), &mt);

    // Rayon jobs across sizes & return types
    ex_rayon_jobs::<1, ()>();
    ex_rayon_jobs::<2, ()>();
    ex_rayon_jobs::<4, ()>();
    ex_rayon_jobs::<6, ()>();
    ex_rayon_jobs::<8, ()>();
    ex_rayon_jobs::<12, ()>();
    ex_rayon_jobs::<16, ()>();
    ex_rayon_jobs::<24, ()>();
    ex_rayon_jobs::<2, u64>();
    ex_rayon_jobs::<4, (u64, u64)>();
    ex_rayon_jobs::<4, Option<u64>>();
    ex_rayon_jobs::<4, Result<(), String>>();
    ex_rayon_jobs::<4, Vec<u64>>();
    ex_rayon_jobs::<4, OutCopy<4>>();
    ex_rayon_jobs::<4, OutCopy<8>>();
    ex_rayon_jobs::<4, OutDrop<2>>();
    ex_rayon_jobs::<4, OutDrop<6>>();

    // Rayon parallel iterators
    ex_rayon_iter_copy::<1>(&mut Vec::new());
    ex_rayon_iter_copy::<2>(&mut Vec::new());
    ex_rayon_iter_copy::<3>(&mut Vec::new());
    ex_rayon_iter_copy::<4>(&mut Vec::new());
    ex_rayon_iter_copy::<6>(&mut Vec::new());
    ex_rayon_iter_copy::<8>(&mut Vec::new());
    ex_rayon_iter_copy::<12>(&mut Vec::new());
    ex_rayon_iter_copy::<16>(&mut Vec::new());

    ex_rayon_iter_drop::<0>(&mut Vec::new());
    ex_rayon_iter_drop::<1>(&mut Vec::new());
    ex_rayon_iter_drop::<2>(&mut Vec::new());
    ex_rayon_iter_drop::<4>(&mut Vec::new());
    ex_rayon_iter_drop::<6>(&mut Vec::new());
    ex_rayon_iter_drop::<8>(&mut Vec::new());
    ex_rayon_iter_drop::<12>(&mut Vec::new());

    // Crossbeam deque
    ex_crossbeam(PayCopy::<1>::make(), PayCopy::<1>::make());
    ex_crossbeam(PayCopy::<2>::make(), PayCopy::<2>::make());
    ex_crossbeam(PayCopy::<4>::make(), PayCopy::<4>::make());
    ex_crossbeam(PayCopy::<8>::make(), PayCopy::<8>::make());
    ex_crossbeam(PayDrop::<1>::make(), PayDrop::<1>::make());
    ex_crossbeam(PayDrop::<4>::make(), PayDrop::<4>::make());
}
