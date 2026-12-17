use agent_set_insert_probe::{add, another, fill, more, replace, replace_at};
use std::hint::black_box;

fn main() {
    black_box([
        add as *const (),
        more as *const (),
        fill as *const (),
        another as *const (),
        replace as *const (),
        replace_at as *const (),
    ]);
}
