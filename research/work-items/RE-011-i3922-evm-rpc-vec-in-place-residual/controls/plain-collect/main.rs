#![forbid(unsafe_code)]

use node115_rpc_vec_collect::{finish, Entry};
use std::hint::black_box;

fn main() {
    let input = black_box(vec![Entry { words: [1, 2], bytes: vec![3, 4, 5] }]);
    black_box(finish(black_box(input.into_iter())));
}
