//! RE-009 #3923. Static layout probe, MIT. Input records are initialized stand-ins.
//! The boxed leaf represents a pointer only. None of the helpers is linked.
#![allow(dead_code)]
enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<u64>),
}
#[repr(u8)]
enum Error {
    ExpectedLeaf,
    ExpectedChildren,
    Missing,
    WrongCount,
}
type Status = Result<(), Error>;
#[repr(C)]
struct Digest {
    tag: u8,
    bytes: [u8; 32],
}
#[repr(C, align(8))]
struct Value {
    tag: u32,
    body: [u8; 236],
}
unsafe extern "Rust" {
    safe fn create_digest(d: &[u8; 32]) -> Node;
    safe fn visit_digest(d: &[u8; 32], n: &mut Node) -> Status;
    safe fn create_value(d: &Value) -> Node;
    safe fn visit_value(d: &Value, n: &mut Node) -> Status;
    safe fn create_index(d: &u64) -> Node;
    safe fn visit_index(d: &u64, n: &mut Node) -> Status;
}
#[inline(always)]
fn visit<T>(
    v: Option<&T>,
    n: &mut Node,
    create: fn(&T) -> Node,
    write: fn(&T, &mut Node) -> Status,
) -> Status {
    let Some(d) = v else {
        let index = 1;
        let Node::Children(c) = n else {
            return Err(Error::ExpectedChildren);
        };
        let slot = c.get_mut(1).ok_or(Error::Missing)?;
        return visit_index(&index, slot.get_or_insert_with(|| create_index(&index)));
    };
    let index = 0;
    let Node::Children(c) = n else {
        return Err(Error::ExpectedChildren);
    };
    {
        let slot = c.get_mut(0).ok_or(Error::Missing)?;
        write(d, slot.get_or_insert_with(|| create(d)))?;
    }
    let slot = c.get_mut(1).ok_or(Error::Missing)?;
    visit_index(&index, slot.get_or_insert_with(|| create_index(&index)))
}
#[unsafe(no_mangle)]
fn digest(d: &Digest, n: &mut Node) -> Status {
    visit(
        (d.tag != 1).then_some(&d.bytes),
        n,
        create_digest,
        visit_digest,
    )
}
#[unsafe(no_mangle)]
fn value(d: &Value, n: &mut Node) -> Status {
    visit((d.tag != 0x86).then_some(d), n, create_value, visit_value)
}
#[unsafe(no_mangle)]
fn unit(_: &(), n: &mut Node) -> Status {
    match n {
        Node::Leaf(_) => Ok(()),
        _ => Err(Error::ExpectedLeaf),
    }
}
const _: () = {
    assert!(size_of::<Digest>() == 33 && align_of::<Digest>() == 1);
    assert!(size_of::<Value>() == 240 && align_of::<Value>() == 8);
    assert!(size_of::<Node>() == 24 && size_of::<Option<Node>>() == 24);
    assert!(size_of::<Status>() == 1);
};
