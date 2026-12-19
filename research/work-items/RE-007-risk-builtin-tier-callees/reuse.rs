// SPDX-License-Identifier: MIT
fn trim(d: &mut VecDeque<(u64, Row)>, len: usize) {
    d.shrink_to(len)
}

fn reuse(it: std::vec::IntoIter<(u64, Row)>) -> Vec<(u64, Row)> {
    it.collect()
}

fn main() {
    std::hint::black_box(reuse as *const ());
    std::hint::black_box(trim as *const ());
    std::hint::black_box((&*BUILTINS, more as *const (), grow as *const ()));
}
