//! The same bridges reached through rayon's public iterators.
use crate::rows::*;
use rayon::prelude::*;
use std::hint::black_box;

pub struct Env(pub u64, pub String);
impl Env {
    #[inline(never)]
    fn pick<S: ?Sized, T: Default>(&self, s: &S) -> Option<T> {
        black_box(s);
        (self.0 > 3).then(T::default)
    }
    #[inline(never)]
    fn turn<S: ?Sized, T: Default>(&self, s: &S) -> T {
        black_box((s, self));
        T::default()
    }
}

pub fn lists<S: Sync, T: Send + Default>(src: &[S], env: &Env, other: &Env) {
    drop(black_box(src.par_iter().filter_map(|s| env.pick::<S, T>(s)).collect::<Vec<T>>()));
    drop(black_box(src.par_iter().filter(|s| other.0 > 5 && black_box(s).eq_ptr(s)).filter_map(|s| env.pick::<S, T>(s)).collect::<Vec<T>>()));
    drop(black_box(src.par_iter().map(|s| other.turn::<S, u64>(s)).filter_map(|s| env.pick::<u64, T>(&s)).collect::<Vec<T>>()));
    drop(black_box(src.par_iter().enumerate().filter_map(|(_, s)| env.pick::<S, T>(s)).collect::<Vec<T>>()));
}
pub fn fills<S: Sync, T: Send + Default>(src: &[S], env: &Env, other: &Env) {
    drop(black_box(src.par_iter().map(|s| env.turn::<S, T>(s)).collect::<Vec<T>>()));
    drop(black_box(src.par_iter().enumerate().map(|(_, s)| env.turn::<S, T>(s)).collect::<Vec<T>>()));
    drop(black_box(src.par_chunks(3).map(|s| env.turn::<[S], T>(s)).collect::<Vec<T>>()));
    drop(black_box(src.par_iter().zip(src).map(|(s, _)| other.turn::<S, T>(s)).collect::<Vec<T>>()));
}
trait EqPtr { fn eq_ptr(&self, other: &Self) -> bool; }
impl<T> EqPtr for &T { fn eq_ptr(&self, other: &Self) -> bool { std::ptr::eq(*self, *other) } }

pub fn all(env: &Env) {
    let words = black_box(vec![Row([1u64; 5]); 64]);
    let pairs = black_box(vec![Row([1u64; 14]); 64]);
    macro_rules! go { ($($t:ty),* $(,)?) => { $(
        lists::<_, $t>(&words, env, env);
        lists::<_, $t>(&pairs, env, env);
        fills::<_, $t>(&words, env, env);
    )* } }
    go!(Row<1>, Row<2>, Row<3>, Row<4>, Row<5>, Row<7>, Row<13>, User, Tagged, Named<0>, Vec<Row<9>>, Keyed<3, 6, 0>, Keyed<3, 9, 0>, Keyed<3, 9, 7>, Maybe<3, 2, 2>, Mapped, Vec<Vec<Row<3>>>);
    words.par_iter().for_each(|s| env.turn::<_, ()>(s));
    words.par_iter().map(|s| env.turn::<_, u64>(s)).for_each(|s| env.turn::<_, ()>(&s));
    pairs.par_iter().enumerate().for_each(|s| env.turn::<_, ()>(&s));
    black_box(words.par_iter().map(|s| env.turn::<_, u64>(s)).sum::<u64>());
}
pub fn threes<S: Sync, T: Send + Default>(src: &[S], a: &Env, b: &Env, c: &Env) {
    drop(black_box(src.par_iter().map(|s| { black_box((b, c)); a.turn::<S, T>(s) }).collect::<Vec<T>>()));
    let mut v: Vec<T> = Vec::new();
    src.par_iter().map(|s| { black_box((b, c)); a.turn::<S, T>(s) }).collect_into_vec(&mut v);
    drop(black_box(v));
}
pub fn more(env: &Env) {
    let words = black_box(vec![Row([1u64; 5]); 64]);
    threes::<_, Row<5>>(&words, env, env, env);
    threes::<_, Named<2>>(&words, env, env, env);
    threes::<_, Keyed<1, 3, 1>>(&words, env, env, env);
    threes::<_, Maybe<1, 3, 1>>(&words, env, env, env);
    threes::<_, Keyed<2, 3, 0>>(&words, env, env, env);
    threes::<_, Keyed<2, 9, 0>>(&words, env, env, env);
    threes::<_, Maybe<2, 3, 0>>(&words, env, env, env);
    threes::<_, Mapped>(&words, env, env, env);
}
pub fn ones<S: Sync, T: Send + Default>(src: &[S], env: &Env) {
    drop(black_box(src.par_iter().map(|s| env.turn::<S, T>(s)).collect::<Vec<T>>()));
}
pub fn most(env: &Env) {
    let words = black_box(vec![Row([1u64; 5]); 64]);
    ones::<_, Res>(&words, env);
    ones::<_, Vec<Res>>(&words, env);
}
