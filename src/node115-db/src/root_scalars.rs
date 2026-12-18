//! Scalar root visitors for snapshot slots. The wire encoding used to
//! persist a snapshot is independent of these little-endian hash inputs.
use crate::{root_dispatch::VisitError, snapshot_root::SnapshotRoot};
use std::io::Write;

#[inline]
fn append<W: Write>(root: &mut SnapshotRoot<W>, bytes: &[u8]) -> Result<(), VisitError> {
    let SnapshotRoot::Leaf(writer) = root else {
        return Err(VisitError::Unknown0);
    };
    // These visitors log a failed write and still return status 4.
    if let Err(error) = writer.write_all(bytes) {
        eprintln!("hash error: {error}");
    }
    Ok(())
}

#[inline]
pub fn byte<W: Write>(value: &u8, root: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
    append(root, &value.to_le_bytes())
}

#[inline]
pub fn word<W: Write>(value: &u64, root: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
    append(root, &value.to_le_bytes())
}

#[inline]
pub fn double<W: Write>(value: &f64, root: &mut SnapshotRoot<W>) -> Result<(), VisitError> {
    append(root, &value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, BufWriter};

    #[test]
    fn exact_boundary_and_binary64_bits() {
        let mut leaf = SnapshotRoot::Leaf(Box::new(BufWriter::with_capacity(8, Vec::new())));
        word(&0x0807060504030201, &mut leaf).unwrap();
        byte(&0xff, &mut leaf).unwrap();
        double(&-0.0, &mut leaf).unwrap();
        let nan = 0x7ff8_0000_0000_0031;
        double(&f64::from_bits(nan), &mut leaf).unwrap();
        let SnapshotRoot::Leaf(writer) = leaf else {
            unreachable!()
        };
        let bytes = writer.into_inner().unwrap();
        assert_eq!(&bytes[..9], &[1, 2, 3, 4, 5, 6, 7, 8, 255]);
        assert_eq!(&bytes[9..17], &[0, 0, 0, 0, 0, 0, 0, 128]);
        assert_eq!(&bytes[17..], &nan.to_le_bytes());
    }

    #[test]
    fn wrong_variant_fails_but_write_error_is_reported_as_success() {
        let mut children = SnapshotRoot::<Vec<u8>>::Children(Vec::new());
        assert_eq!(word(&42, &mut children), Err(VisitError::Unknown0));
        assert_eq!(VisitError::Unknown0 as u8, 0);
        struct Broken(usize);
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut leaf = SnapshotRoot::Leaf(Box::new(BufWriter::with_capacity(1, Broken(0))));
        assert_eq!(byte(&0, &mut leaf), Ok(()));
        let SnapshotRoot::Leaf(writer) = leaf else {
            unreachable!()
        };
        assert_eq!(writer.get_ref().0, 1);
    }
}
