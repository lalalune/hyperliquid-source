#![forbid(unsafe_code)]
use root_timestamp::Stamp;
use root_writers::Writer;
#[cfg(test)]
use std::io::Write;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Writer>),
}
#[repr(u8)]
#[derive(Debug, PartialEq)]
pub enum Error {
    NotLeaf,
    NotBranch,
    Unknown,
    ChildCount,
}

#[inline(never)]
pub fn timestamp(value: &Stamp, node: &mut Node) -> Result<(), Error> {
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    let pair = u64::from_le_bytes(value.date_and_seconds);
    root_timestamp::write_time(pair as i32, out, (pair >> 32) as u32, value.nanos);
    Ok(())
}
fn main() {
    std::hint::black_box(timestamp as *const ());
}

#[cfg(test)]
mod tests;
