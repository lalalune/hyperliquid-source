// SPDX-License-Identifier: MIT
fn trim(d: &mut VecDeque<(u64, Row)>, len: usize) {
    d.shrink_to(len)
}

fn main() {
    std::hint::black_box(trim as *const ());
    std::hint::black_box((&*BUILTINS, more as *const (), grow as *const ()));
}
