//! Ownership projection of the #115 snapshot cleanup paths. Only the drop
//! order, strides and owned fields are inferred. Opaque words have no
//! interpretation here. These are native Rust values, never a wire format.

#[repr(C)]
#[derive(Default)]
pub struct Record {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub children: Vec<Record>,
    pub last: Vec<u8>,
    pub opaque: [u64; 9],
}

/// Both vector cleanup loops select the record at +32 for a zero tag and
/// +8 otherwise. The trailing words differ between the two layouts.
#[repr(u64)]
pub enum Entry<const N: usize> {
    Prefixed([u64; 3], Record),
    Suffixed(Record, [u64; N]),
}

pub type Entries200 = Vec<Entry<3>>;
pub type Entries208 = Vec<Entry<4>>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn check_entries<const N: usize>(stride: usize) {
        assert_eq!(size_of::<Entry<N>>(), stride);
        let nested = Record {
            children: vec![Record::default(), Record::default()],
            ..Default::default()
        };
        let mut entries = Vec::with_capacity(4);
        entries.push(Entry::Prefixed([0; 3], nested));
        entries.push(Entry::Suffixed(Record::default(), [0; N]));
        for entry in &entries {
            let (record, offset) = match entry {
                Entry::Prefixed(_, record) => (record, 32),
                Entry::Suffixed(record, _) => (record, 8),
            };
            assert_eq!(
                std::ptr::from_ref(record).addr() - std::ptr::from_ref(entry).addr(),
                offset
            );
        }
        entries.clear();
        assert_eq!(entries.capacity(), 4);
    }

    #[test]
    fn snapshot_record_ownership_layout() {
        assert_eq!(size_of::<Record>(), 168);
        assert_eq!(offset_of!(Record, second), 24);
        assert_eq!(offset_of!(Record, children), 48);
        assert_eq!(offset_of!(Record, last), 72);
        check_entries::<3>(200);
        check_entries::<4>(208);
    }
}
