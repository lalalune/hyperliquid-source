use std::{hint::black_box, sync::Arc};

// Distinct Arc element types preserve the row and block cache relationship.
pub struct Environment(u64);
pub struct Cache(u64);
pub struct Block {
    cached: Option<Arc<Cache>>,
}
pub struct Guard {
    env: Option<Arc<Environment>>,
    cached: Option<Arc<Cache>>,
    block: Option<Block>,
}
pub struct Descriptor {
    name: String,
    options: Options,
}
pub struct Options {
    id: usize,
    keep: Guard,
}

impl Guard {
    fn cloned(&self) -> Guard {
        Guard {
            env: self.env.as_ref().map(Arc::clone),
            cached: self.cached.as_ref().map(Arc::clone),
            block: self.block.as_ref().map(|b| Block { cached:b.cached.as_ref().map(Arc::clone) }),
        }
    }
}
#[inline(never)]
fn build(options:&Options, input:&[Descriptor]) -> Vec<Guard> {
    std::iter::once(options.keep.cloned())
        .chain(input.iter().map(|d| d.options.keep.cloned())).collect()
}
pub fn retain() {
    black_box(build as *const ());
    black_box(std::ptr::drop_in_place::<Guard> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<Guard>> as *const ());
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
