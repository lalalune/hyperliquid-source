//! Two records with different empty tag types but identical tags at run time.
//! No concrete Rust type name for the empty field is implied by this probe.
#[allow(dead_code)]
mod groups;
use groups::{group, Error, Node, Visit};

type Status = Result<(), Error>;

#[repr(transparent)]
pub struct Value(u64);

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn allocate_word() -> Node;
    safe fn add_word(arg: &Value, out: &mut Node) -> Status;
}

impl Visit for Value {
    fn visit(&self, out: &mut Node) -> Status {
        add_word(self, out)
    }
    fn children(&self) -> Node {
        allocate_word()
    }
}

pub struct Empty<const N: u8>;

impl<const N: u8> Visit for Empty<N> {
    fn visit(&self, out: &mut Node) -> Status {
        match out {
            Node::Children(_) => Ok(()),
            Node::Leaf(_) => Err(Error::NotChildren),
        }
    }
    fn children(&self) -> Node {
        Node::Children(Vec::new())
    }
}

#[repr(C)]
pub struct Pair<const N: u8> {
    #[cfg(tag_first)]
    tag: Empty<N>,
    value: Value,
    #[cfg(not(tag_first))]
    tag: Empty<N>,
}

const _: () = {
    assert!(std::mem::size_of::<Pair<0>>() == 8);
    assert!(std::mem::offset_of!(Pair<0>, value) == 0);
    assert!(std::mem::offset_of!(Pair<0>, tag) == if cfg!(tag_first) { 0 } else { 8 });
};

#[inline(always)]
fn run<const N: u8>(v: &Pair<N>, out: &mut Node) -> Status {
    group(out, [&[&v.value], &[&v.tag]])
}

#[unsafe(no_mangle)]
pub fn first(v: &Pair<1>, out: &mut Node) -> Status {
    run(v, out)
}

#[unsafe(no_mangle)]
pub fn second(v: &Pair<2>, out: &mut Node) -> Status {
    run(v, out)
}

#[cfg(not(test))]
fn main() {
    std::hint::black_box([first as *const (), second as *const (), group::<2> as *const ()]);
}

#[cfg(test)]
fn add_word(v: &Value, out: &mut Node) -> Status {
    let Node::Children(items) = out else { return Err(Error::NotChildren) };
    if v.0 == 42 {
        items.push(None);
        Ok(())
    } else {
        Err(Error::Unseen2)
    }
}

#[cfg(test)]
fn allocate_word() -> Node {
    Node::Children(Vec::new())
}

#[cfg(test)]
#[test]
fn repeated_and_failed() {
    let one = Pair { tag: Empty::<1>, value: Value(42) };
    let two = Pair { tag: Empty::<2>, value: Value(42) };
    let mut n = Node::Children(vec![None, None]);
    assert_eq!(first(&one, &mut n), Ok(()));
    assert_eq!(second(&two, &mut n), Ok(()));
    let Node::Children(slots) = n else { panic!() };
    assert!(matches!(&slots[0],Some(Node::Children(a)) if a.len()==2));
    assert!(matches!(&slots[1],Some(Node::Children(a)) if a.is_empty()));
    let mut short = Node::Children(vec![None]);
    assert_eq!(first(&one, &mut short), Err(Error::ChildCount));
    let mut bad = Node::Children(vec![None, None]);
    assert_eq!(second(&Pair { tag: Empty::<2>, value: Value(43) }, &mut bad), Err(Error::Unseen2));
    assert!(matches!(&bad, Node::Children(a) if a[0].is_some() && a[1].is_none()));
}
