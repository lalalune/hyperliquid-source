#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::sync::Arc;

#[repr(C)]
#[derive(Clone)]
struct Cell<T, const P: usize, const Q: usize>([u64; P], T, [u64; Q]);

fn retain<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
}

fn convert<T, U>(v: Vec<T>, f: fn(T) -> U) -> Vec<U> {
    v.into_iter().map(f).collect()
}

fn iter<T>() {
    retain::<std::vec::IntoIter<T>>();
    #[cfg(map)]
    retain::<std::iter::Map<std::vec::IntoIter<T>, fn(T) -> ()>>();
    #[cfg(extra)]
    retain::<(std::vec::IntoIter<T>, Vec<T>)>();
    #[cfg(arc)]
    retain::<Arc<std::vec::IntoIter<T>>>();
}

fn vec<T>() {
    retain::<Vec<T>>();
    #[cfg(map)]
    black_box(std::mem::drop as fn(Vec<T>));
    #[cfg(extra)]
    retain::<(Vec<T>, Vec<T>)>();
    #[cfg(arc)]
    retain::<Arc<Vec<T>>>();
}

fn shared<T: Clone>() {
    retain::<Arc<Vec<T>>>();
    retain::<std::sync::Weak<Vec<T>>>();
    black_box(Arc::make_mut as fn(&mut Arc<Vec<T>>) -> &mut Vec<T>);
}

fn small<T>() {
    vec::<Cell<T, 2, 40>>();
    vec::<Cell<T, 2, 39>>();
    vec::<Cell<T, 0, 84>>();
    vec::<Cell<T, 0, 40>>();
    vec::<Cell<T, 0, 159>>();
    iter::<Cell<T, 0, 8>>();
    iter::<Cell<T, 6, 6>>();
    iter::<Cell<T, 5, 4>>();
    retain::<std::iter::Map<std::vec::IntoIter<Cell<T, 5, 4>>, fn(Cell<T, 5, 4>) -> ()>>();
    black_box(convert::<[u64; 38], Cell<T, 0, 35>> as fn(_, _) -> _);
}

fn main() {
    small::<std::collections::BTreeMap<String, String>>();
    small::<Vec<Vec<String>>>();
    small::<Vec<Arc<String>>>();
    small::<Vec<bytes::Bytes>>();
    shared::<Cell<String, 2, 3>>();
    shared::<Cell<String, 0, 3>>();
    iter::<Cell<Vec<[u64; 4]>, 0, 3>>();
    iter::<Cell<String, 11, 3>>();
    iter::<Cell<String, 0, 8>>();
    black_box(convert::<[u64; 21], Cell<String, 0, 8>> as fn(_, _) -> _);
    black_box(convert::<[u64; 11], Cell<String, 0, 8>> as fn(_, _) -> _);
    black_box(convert::<[u64; 12], Cell<String, 0, 8>> as fn(_, _) -> _);
    black_box(convert::<[u64; 13], Cell<String, 0, 8>> as fn(_, _) -> _);
}
