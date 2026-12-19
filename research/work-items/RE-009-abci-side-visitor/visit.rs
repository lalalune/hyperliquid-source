use root::{Error, Node, Status, Visit};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Side([u64; 4]);
unsafe extern "Rust" {
    safe fn external_map(item: &Side, out: &mut Node) -> Status;
    safe fn external_create(item: &Side) -> Node;
}
impl Visit for Side {
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Status {
        external_map(self, out)
    }
    #[inline(never)]
    fn children(&self) -> Node {
        external_create(self)
    }
}
// Grouping follows RE-002-node115-elf-root-lists/lists.rs.
pub fn group<const N: usize>(out: &mut Node, parts: [&[&dyn Visit]; N]) -> Status {
    let Node::Children(slots) = out else {
        return Err(Error::NotChildren);
    };
    let slots: &mut [Option<Node>; N] = slots
        .as_mut_slice()
        .try_into()
        .map_err(|_| Error::ChildCount)?;
    for (part, slot) in parts.into_iter().zip(slots) {
        for item in part {
            item.visit(slot.get_or_insert_with(|| item.children()))?;
        }
    }
    Ok(())
}
#[repr(transparent)]
pub struct Wrap(Side);
impl Visit for Wrap {
    #[inline(always)]
    fn visit(&self, out: &mut Node) -> Status {
        group(out, [&[&self.0]])
    }
    #[inline(always)]
    fn children(&self) -> Node {
        let mut v = Vec::with_capacity(1);
        v.push(None);
        Node::Children(v)
    }
}
#[inline(never)]
pub fn array(x: &[Wrap; 2], out: &mut Node) -> Status {
    group(out, [&[&x[0], &x[1]], &[&(x.len() as u64)]])
}
#[unsafe(no_mangle)]
pub fn visit(x: &[Wrap; 2], out: &mut Node) -> Status {
    array(x, out)
}
fn main() {
    std::hint::black_box(visit);
}
