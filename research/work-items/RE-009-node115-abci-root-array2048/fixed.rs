#[allow(dead_code)]
#[path = "../RE-002-node115-elf-root-groups/groups.rs"]
mod model;
use model::{Error, Node, Visit, group};
type ResultCode = Result<(), Error>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply(id: usize, field: *const (), out: &mut Node) -> ResultCode;
    safe fn init(id: usize, field: *const ()) -> Node;
}
macro_rules! leaf {
    ($t:ty) => {
        impl Visit for $t {
            fn visit(&self, out: &mut Node) -> ResultCode {
                apply(size_of::<Self>(), (&raw const *self).cast(), out)
            }
            fn children(&self) -> Node {
                init(size_of::<Self>(), (&raw const *self).cast())
            }
        }
    };
}
leaf!(u8);
leaf!(u64);
#[unsafe(no_mangle)]
pub fn bytes(s: &[u8; 2048], o: &mut Node) -> ResultCode {
    let all = s.each_ref().map(|item| item as &dyn Visit);
    group(o, [&all, &[&(s.len() as u64)]])
}
// Keep the generic group code and its out-of-line node drop visible.
fn main() {
    std::hint::black_box([
        bytes as *const (),
        group::<1> as *const (),
        group::<2> as *const (),
    ]);
}

#[cfg(test)]
include!("tests.rs");
