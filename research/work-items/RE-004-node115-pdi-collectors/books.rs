use std::hint::black_box;
include!("allocator.rs");

#[repr(C)]
pub struct Book([u64; 36]);
#[inline(never)]
fn list<I: ExactSizeIterator>(it: I) -> Vec<I::Item> {
    let mut out: Vec<I::Item> = Vec::with_capacity(it.len());
    out.extend(it);
    out
}
fn keep<I: ExactSizeIterator>(it: I) -> Vec<I::Item> {
    black_box(list::<I> as fn(I) -> Vec<I::Item>)(it)
}
pub fn by_token<'a>(indices: &[usize], books: &'a Vec<Book>) -> Vec<(usize, &'a Book)> {
    keep(indices.iter().map(move |&i| (i, &books[i])))
}
fn main() {
    black_box(by_token as *const ());
}
#[test]
fn stored_order() {
    let books = vec![Book([99; 36]), Book([8; 36]), Book([7; 36])];
    assert_eq!(std::mem::size_of::<Book>(), 288);
    for ids in [vec![], vec![2, 1, 2, 0], (0..130).map(|x| x % 3).collect()] {
        let selected = by_token(&ids, &books);
        assert_eq!(
            (selected.len(), selected.capacity()),
            (ids.len(), ids.len())
        );
        for ((id, book), requested) in selected.into_iter().zip(ids) {
            assert_eq!(id, requested);
            assert!(std::ptr::eq(book, &books[id]));
        }
    }
}
#[test]
fn out_of_bounds() {
    let books = vec![Book([0; 36])];
    for ids in [vec![1], vec![0, usize::MAX], vec![0, 0, 1, 0]] {
        assert!(std::panic::catch_unwind(|| by_token(&ids, &books)).is_err());
    }
}
