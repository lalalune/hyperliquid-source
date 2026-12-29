// ThinLTO binary root for RE-007 #3920 (0x2703230).
#[global_allocator]
static G: jem::Jem = jem::Jem;

use l1::*;
use std::hint::black_box as bb;

fn main() {
    let st = Box::leak(Box::new(State {
        inner: Inner {
            v: Vec::new(),
            pad: [0; 245],
        },
        blocks: Vec::new(),
    }));
    let mut t = qtys::Qty(bb(0));
    let out = clearinghouses::run(bb(st), bb(Vec::new()), bb(&[0; 20]), bb(&None), bb(&None), &mut t);
    bb(out);
    clearinghouses::keep_abi();
    bb(t.0);
}
