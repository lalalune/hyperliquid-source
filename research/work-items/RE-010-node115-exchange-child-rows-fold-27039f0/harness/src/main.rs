//! Child rows of an order: `children.into_iter().map(|order| render(..)).collect()`, whose loop is
//! `vec::IntoIter<Order>::fold`. Sizes and offsets are those of the node; names are descriptive.
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;
/// Part whose drop can unwind.
pub struct Part(pub u64);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 7 {
            panic!("part");
        }
    }
}
mod entry;
use entry::Row;
pub mod modify {
    use super::{black_box, entry::*};
    macro_rules! renderer {
        ($render:ident, $tag:literal) => {
            /// Stand-in for the renderer 0x23da5f0: only the argument record, the child rows and the result size are modelled.
            #[inline(never)]
            pub fn $render(book: &Book, e: Entry) -> Row {
                let Entry { time, order, user, spot_meta, oid, route, children } = e;
                black_box((book, &order, &time, &user, spot_meta, oid, &route, $tag));
                let rows: Vec<Row> = children
                    .into_iter()
                    .map(|order| $render(book, Entry { order, user, spot_meta, oid, time, route: route.clone(), children: Vec::new() }))
                    .collect();
                Row { coin: black_box(String::new()), side: black_box(String::new()), children: rows, order_type: black_box(String::new()), part: super::Part(1), words: black_box([0; 8]) }
            }
        };
    }
    renderer!(render_a, 1);
    renderer!(render_b, 2);
}
/// Other folds over owned rows: they weigh on the codegen unit of `vec::IntoIter`.
pub mod extra {
    #[inline(never)]
    pub fn fold<T: Copy + std::ops::BitXor<Output = T> + Default>(v: Vec<T>) -> T { v.into_iter().fold(T::default(), |a, b| a ^ b) }
}
fn main() {
    black_box(modify::render_a as fn(&entry::Book, entry::Entry) -> Row);
    black_box(modify::render_b as fn(&entry::Book, entry::Entry) -> Row);
    black_box(extra::fold::<u8>(black_box(Vec::new())));
    black_box(extra::fold::<u16>(black_box(Vec::new())));
    black_box(extra::fold::<u32>(black_box(Vec::new())));
    black_box(extra::fold::<u64>(black_box(Vec::new())));
}
