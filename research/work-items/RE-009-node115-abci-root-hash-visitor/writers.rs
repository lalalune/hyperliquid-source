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
type Status = Result<(), Error>;

#[inline(always)]
fn append(out: &mut Writer, data: &[u8]) {
    if let Err(e) = out.write_all(data) {
        eprintln!("hash error: {e}");
    }
}
#[inline(never)]
fn write_bytes(out: &mut Writer, data: &[u8]) {
    append(out, &data.len().to_le_bytes());
    append(out, data);
}
#[inline(never)]
pub fn name(text: &String, node: &mut Node) -> Status {
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    write_bytes(out, text.as_bytes());
    Ok(())
}
#[inline(never)]
pub fn fixed<const N: usize>(data: &[u8; N], node: &mut Node) -> Status {
    let bytes = *data;
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    append(out, &bytes);
    Ok(())
}
#[inline(never)]
pub fn float(value: &f64, node: &mut Node) -> Status {
    let bytes = value.to_le_bytes();
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    append(out, &bytes);
    Ok(())
}

/// Stand-in for the item whose 32-byte hash #115 reads through the out-of-line
/// getter at 0x3ef3bd0 (a per-variant OnceLock cache, not rebuilt here).
pub struct Hashed {
    hash: [u8; 32],
}
impl Hashed {
    #[inline(never)]
    pub fn hash(&self) -> &[u8; 32] {
        std::hint::black_box(&self.hash)
    }
}
#[inline(never)]
pub fn hashed(item: &Hashed, node: &mut Node) -> Status {
    let bytes = *item.hash();
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    append(out, &bytes);
    Ok(())
}
fn main() {
    std::hint::black_box([
        name as *const (),
        fixed::<1> as *const (),
        fixed::<4> as *const (),
        fixed::<8> as *const (),
        fixed::<20> as *const (),
        fixed::<32> as *const (),
        fixed::<16> as *const (),
        float as *const (),
        hashed as *const (),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_abci_blake3::Blake3Hasher;
    use root_writers::Digest;

    fn leaf(capacity: usize) -> Node {
        Node::Leaf(Box::new(Writer::with_capacity(capacity, Digest::default())))
    }

    #[test]
    fn branch_rejects_both_shapes() {
        let mut branch = Node::Children(vec![None]);
        assert_eq!(name(&"abc".into(), &mut branch), Err(Error::NotLeaf));
        assert_eq!(fixed(&[0; 20], &mut branch), Err(Error::NotLeaf));
        assert!(matches!(branch,Node::Children(v) if matches!(v.as_slice(),[None])));
    }

    #[test]
    fn prefix_counts_utf8_bytes_even_across_flush() {
        let mut expected = Blake3Hasher::new();
        let data = [
            0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0xc3, 0xa9, 0,
        ];
        expected.update(&data);
        for cap in [0, 1, 7, 8, 9, 16, 19, 20, 32768] {
            let mut node = leaf(cap);
            name(&String::new(), &mut node).unwrap();
            name(&"é\0".into(), &mut node).unwrap();
            let Node::Leaf(mut w) = node else {
                unreachable!()
            };
            if cap > 19 {
                assert_eq!(w.buffer(), data);
            }
            w.flush().unwrap();
            assert_eq!(w.get_ref().finish(), expected.finalize());
        }
    }

    #[test]
    fn fixed_width_and_float_preserve_bits() {
        let mut node = leaf(32768);
        fixed(&[1], &mut node).unwrap();
        fixed(&[2; 4], &mut node).unwrap();
        fixed(&[3; 8], &mut node).unwrap();
        fixed(&[4; 16], &mut node).unwrap();
        fixed(&[5; 20], &mut node).unwrap();
        fixed(&[6; 32], &mut node).unwrap();
        float(&(-0.0), &mut node).unwrap();
        float(&f64::from_bits(0x7ff8_0000_0000_00fe), &mut node).unwrap();
        let Node::Leaf(w) = node else { unreachable!() };
        assert_eq!(
            w.buffer(),
            [
                &[1][..],
                &[2; 4],
                &[3; 8],
                &[4; 16],
                &[5; 20],
                &[6; 32],
                &[0, 0, 0, 0, 0, 0, 0, 128, 254, 0, 0, 0, 0, 0, 248, 127]
            ]
            .concat()
        );
    }

    #[test]
    fn exact_fit_then_flush() {
        let mut node = leaf(0x8000);
        let Node::Leaf(w) = &mut node else {
            unreachable!()
        };
        root_writers::absorb(w, &[1; 0x7ff8]).unwrap();
        fixed(&[2; 8], &mut node).unwrap();
        let Node::Leaf(w) = &node else { unreachable!() };
        assert_eq!(w.buffer().len(), 0x8000);
        fixed(&[3; 8], &mut node).unwrap();
        let Node::Leaf(w) = node else { unreachable!() };
        assert_eq!(w.buffer(), &[3; 8]);
    }
}
