//! Crate of the reply types. `keep` makes the long sort of `restore` an instance of this crate, as in #115.
use std::hint::black_box;
pub type User = [u8; 20];
#[allow(dead_code)]
pub enum Detail<E> { A([u8; 40]), B, C, D, E(E) }
#[allow(dead_code)]
pub enum Reply<E> {
    A(Vec<Detail<E>>), B(Vec<Option<E>>), C([u8; 32]), D(Vec<u64>), E(Option<E>), F(Option<E>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}
pub struct Outcome { pub reply: Result<Reply<String>, String>, pub user: Option<User> }
/// Put the results back in the order of the actions.
#[inline]
pub fn restore<T>(mut done: Vec<(T, usize)>) -> Vec<T> { done.sort_by_key(|r| r.1); done.into_iter().map(|r| r.0).collect() }
#[inline(never)]
pub fn keep() { black_box(restore::<Outcome> as fn(Vec<(Outcome, usize)>) -> Vec<Outcome>); }
