type Sink = blake3::Hasher;
type Writer = std::io::BufWriter<Sink>;
pub enum Node {
    Children(Vec<Option<Node>>),
    Leaf(Box<Writer>),
}
#[repr(u8)]
pub enum Value {
    Leaf([u8; 32]),
    Rows(Vec<Row>),
}
#[repr(C)]
pub struct Row {
    index: u64,
    value: Value,
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn reduce(n: Node) -> Value {
    match n {
        Node::Leaf(b) => Value::Leaf(complete(*b)),
        Node::Children(v) => Value::Rows(
            v.into_iter()
                .enumerate()
                .filter_map(|(i, x)| {
                    Some(Row {
                        index: i as u64,
                        value: reduce(x?),
                    })
                })
                .collect(),
        ),
    }
}
#[inline]
fn complete(b: Writer) -> [u8; 32] {
    let (mut sink, bytes) = b.into_parts();
    let bytes = match bytes {
        Ok(v) => v,
        Err(e) => {
            eprintln!("hash error");
            e.into_inner()
        }
    };
    if !bytes.is_empty() {
        sink.update(&bytes);
    }
    *sink.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn buffered(capacity: usize, data: &[u8]) -> Node {
        let mut writer = BufWriter::with_capacity(capacity, Sink::new());
        writer.write_all(data).unwrap();
        Node::Leaf(Box::new(writer))
    }
    use std::io::BufWriter;

    fn digest(value: Value, data: &[u8]) {
        let Value::Leaf(out) = value else { panic!() };
        assert_eq!(out, *blake3::hash(data).as_bytes());
    }

    #[test]
    fn shape() {
        assert_eq!((size_of::<Sink>(), size_of::<Writer>()), (1912, 1944));
        assert_eq!((size_of::<Node>(), size_of::<Option<Node>>()), (24, 24));
        assert_eq!((size_of::<Value>(), size_of::<Row>()), (40, 48));
        assert_eq!(std::mem::offset_of!(Row, value), 8);
    }

    #[test]
    fn zero_and_buffer_edges() {
        for len in [0, 1, 32767, 32768, 32769] {
            let bytes = vec![29; len];
            digest(reduce(buffered(32768, &bytes)), &bytes);
        }
    }

    #[test]
    fn empty_and_all_missing() {
        for n in [0, 1, 8] {
            let Value::Rows(out) = reduce(Node::Children((0..n).map(|_| None).collect())) else {
                panic!()
            };
            assert!(out.is_empty());
        }
    }

    #[test]
    fn sparse_and_growing() {
        let input = Node::Children(
            (0..14)
                .map(|i| match i {
                    4 => Some(Node::Children(vec![None, Some(buffered(8, b"xyz"))])),
                    i if i % 2 == 0 => Some(buffered(8, &[i])),
                    _ => None,
                })
                .collect(),
        );
        let Value::Rows(rows) = reduce(input) else {
            panic!()
        };
        assert_eq!(rows.len(), 7);
        for (i, row) in rows.into_iter().enumerate() {
            assert_eq!(row.index, (2 * i) as u64);
            if row.index == 4 {
                let Value::Rows(inner) = row.value else {
                    panic!()
                };
                assert_eq!(inner.len(), 1);
                let only = inner.into_iter().next().unwrap();
                assert_eq!(only.index, 1);
                digest(only.value, b"xyz");
            } else {
                digest(row.value, &[row.index as u8]);
            }
        }
    }
}
