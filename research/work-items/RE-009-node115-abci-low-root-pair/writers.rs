#![forbid(unsafe_code)]
use root_writers::Writer;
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
pub fn pair(value: &[[u8; 32]; 2], node: &mut Node) -> Result<(), Error> {
    let bytes = value.each_ref().map(|word| *word);
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    if let Err(e) = out.write_all(bytes.as_flattened()) {
        eprintln!("hash error: {e}");
    }
    Ok(())
}
fn main() {
    std::hint::black_box(pair as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use root_writers::Digest;

    #[test]
    fn word_order_at_buffer_boundary() {
        let input = [
            std::array::from_fn(|i| i as u8),
            std::array::from_fn(|i| 255 - i as u8),
        ];
        let expected: Vec<_> = (0..32).chain((224..=255).rev()).collect();
        for capacity in [63, 64, 65] {
            let mut node = Node::Leaf(Box::new(Writer::with_capacity(capacity, Digest::default())));
            pair(&input, &mut node).unwrap();
            let Node::Leaf(mut out) = node else {
                unreachable!()
            };
            if capacity > 64 {
                assert_eq!(out.buffer(), &expected);
            } else {
                assert!(out.buffer().is_empty());
            }
            out.flush().unwrap();
            let mut check = Digest::default();
            check.write_all(&expected).unwrap();
            assert_eq!(out.get_ref().finish(), check.finish());
        }
    }

    #[test]
    fn rejects_non_leaf() {
        let mut branch = Node::Children(Vec::new());
        assert_eq!(pair(&[[0; 32]; 2], &mut branch), Err(Error::NotLeaf));
    }
}
