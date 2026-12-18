//! The first two inputs of snapshot root slot 32. The name is a
//! length-prefixed leaf. The marker needs its own empty branch.
use crate::{
    root_dispatch::{RootInput, VisitError},
    snapshot_root::SnapshotRoot,
};
use std::io::{BufWriter, Write};

#[inline]
fn append<W: Write>(writer: &mut BufWriter<W>, bytes: &[u8]) {
    if let Err(error) = writer.write_all(bytes) {
        eprintln!("hash error: {error}");
    }
}

#[inline(never)]
fn write_name<W: Write>(writer: &mut BufWriter<W>, name: &str) {
    append(writer, &name.len().to_le_bytes());
    // Even the prefix error edge rejoins the payload path at 0x141a8f4.
    append(writer, name.as_bytes());
}

#[repr(transparent)]
pub struct TrackerName(pub String);

impl<W: Write + Default> RootInput<W> for TrackerName {
    fn create(&self) -> SnapshotRoot<W> {
        SnapshotRoot::Leaf(Box::new(BufWriter::with_capacity(32 * 1024, W::default())))
    }

    fn visit(&self, root: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
        let SnapshotRoot::Leaf(writer) = root else {
            return Err(VisitError::Unknown0);
        };
        write_name(writer, &self.0);
        Ok(())
    }
}

pub struct Marker;

impl<W: Write> RootInput<W> for Marker {
    fn create(&self) -> SnapshotRoot<W> {
        SnapshotRoot::Children(Vec::new())
    }

    fn visit(&self, out: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
        match out {
            SnapshotRoot::Leaf(_) => Err(VisitError::Leaf),
            SnapshotRoot::Children(v) if v.is_empty() => Ok(()),
            SnapshotRoot::Children(_) => Err(VisitError::Count),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root_dispatch::visit_group;
    use std::io;

    #[test]
    fn separate_children_and_utf8_byte_count() {
        let first = TrackerName("验证".into());
        let next = TrackerName(String::new());
        let mut name: Option<SnapshotRoot<Vec<u8>>> = None;
        visit_group(&mut name, &[&first, &next]).unwrap();
        let mut marker: Option<SnapshotRoot<Vec<u8>>> = None;
        visit_group(&mut marker, &[&Marker, &Marker]).unwrap();
        assert_eq!(visit_group(&mut name, &[&Marker]), Err(VisitError::Leaf));
        assert_eq!(
            visit_group(&mut marker, &[&first]),
            Err(VisitError::Unknown0)
        );
        let Some(SnapshotRoot::Leaf(writer)) = name else {
            panic!()
        };
        assert_eq!(writer.capacity(), 32768);
        assert_eq!(
            writer.buffer(),
            b"\x06\0\0\0\0\0\0\0\xe9\xaa\x8c\xe8\xaf\x81\0\0\0\0\0\0\0\0"
        );
        let Some(SnapshotRoot::Children(children)) = &mut marker else {
            panic!()
        };
        assert!(children.is_empty());
        children.push(None);
        assert_eq!(visit_group(&mut marker, &[&Marker]), Err(VisitError::Count));
    }

    #[derive(Default)]
    struct Capture {
        fail_at: usize,
        attempts: Vec<Vec<u8>>,
    }

    impl Write for Capture {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.attempts.push(data.to_vec());
            if self.attempts.len() == self.fail_at {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(data.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn exact_capacity_reaches_writer_and_errors_do_not_short_circuit() {
        for fail_at in 0..=2 {
            let capture = Capture {
                fail_at,
                ..Capture::default()
            };
            let mut slot = SnapshotRoot::Leaf(Box::new(BufWriter::with_capacity(8, capture)));
            TrackerName("abcdefgh".into()).visit(&mut slot).unwrap();
            let SnapshotRoot::Leaf(writer) = slot else {
                panic!()
            };
            assert_eq!(
                writer.get_ref().attempts,
                [8u64.to_le_bytes(), *b"abcdefgh"]
            );
        }
    }
}
