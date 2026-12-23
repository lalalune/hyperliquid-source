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

/// Pairs moved out of a vector (a drain producer) and filtered into rows of a user and two bytes.
pub fn drains(env: &Env) {
    let users = black_box(vec![User([1u8; 20]); 64]);
    let rows = black_box(vec![Row([1u64; 3]); 64]);
    let v: Vec<(&User, &Row<3>)> = black_box(users.iter().zip(rows.iter()).collect());
    drop(black_box(v.into_par_iter().filter_map(|(u, r)| env.pick::<_, Tagged>(&(u, r))).collect::<Vec<Tagged>>()));
}

pub fn all(env: &Env) {
    drains(env);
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
