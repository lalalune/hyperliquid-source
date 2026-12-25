// Appended after the original group definition with inlining enabled.
// The scalar methods remain external. The empty marker methods remain
// separately callable, as in the direct-dispatch companion.
unsafe extern "Rust" {
    safe fn child_word(value: &Word) -> Node;
    safe fn visit_word(value: &Word, out: &mut Node) -> Result<(), Error>;
    safe fn child_marker(value: &Marker) -> Node;
    #[cfg(not(local_marker))]
    safe fn visit_marker(value: &Marker, out: &mut Node) -> Result<(), Error>;
}

#[repr(transparent)]
pub struct Word(u64);
struct Marker;
#[repr(C)]
pub struct Pair(Word, Marker);

impl Visit for Word {
    #[inline(always)]
    fn children(&self) -> Node {
        child_word(self)
    }
    #[inline(always)]
    fn visit(&self, out: &mut Node) -> Result<(), Error> {
        visit_word(self, out)
    }
}

impl Visit for Marker {
    #[inline(never)]
    fn children(&self) -> Node {
        child_marker(self)
    }
    #[inline(never)]
    fn visit(&self, out: &mut Node) -> Result<(), Error> {
        #[cfg(local_marker)]
        match out {
            Node::Leaf(_) => Ok(()),
            Node::Children(_) => Err(Error::Unseen0),
        }
        #[cfg(not(local_marker))]
        visit_marker(self, out)
    }
}

#[unsafe(no_mangle)]
pub fn paired(row: &Pair, out: &mut Node) -> Result<(), Error> {
    inlined_group(out, [&[&row.0], &[&row.1]])
}

#[cfg(outlined)]
#[unsafe(no_mangle)]
pub fn caller(row: &Pair, out: &mut Node) -> Result<(), Error> {
    group(out, [&[&row.0], &[&row.1]])
}

fn main() {
    #[cfg(outlined)]
    std::hint::black_box(caller as *const ());
    std::hint::black_box([
        paired as *const (),
        Marker::visit as *const (),
        Marker::children as *const (),
    ]);
}
