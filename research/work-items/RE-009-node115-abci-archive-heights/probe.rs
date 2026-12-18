//! RE-009 #3923. Archive member selection and naming in node #115.
use std::collections::BTreeSet;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The archive reads only the final word in these operations.
#[repr(C)]
pub struct Record {
    pub descriptor: [u64; 3],
    pub height: u64,
}

#[inline(never)]
pub fn heights(rows: &[&Record]) -> Vec<String> {
    rows.iter().map(|r| r.height.to_string()).collect()
}

#[inline(never)]
pub fn matching<'a>(names: &BTreeSet<String>, rows: &'a [Record]) -> Vec<&'a Record> {
    rows.iter()
        .filter(|row| names.contains(&row.height.to_string()))
        .collect()
}

fn main() {
    std::hint::black_box(matching as *const ());
    std::hint::black_box(heights as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(height: u64) -> Record {
        Record {
            descriptor: [9, 8, 7],
            height,
        }
    }

    #[test]
    fn grouping_and_boundaries() {
        assert_eq!(std::mem::size_of::<Record>(), 32);
        assert_eq!(std::mem::offset_of!(Record, height), 24);
        let rows = [
            0,
            9,
            10,
            99,
            100,
            999,
            1000,
            9999,
            10000,
            9_999_999,
            10_000_000,
            u64::MAX,
        ]
        .map(record);
        let strings = [
            "0",
            "9",
            "10",
            "99",
            "100",
            "999",
            "1000",
            "9999",
            "10000",
            "9999999",
            "10000000",
            "18446744073709551615",
        ];
        let names = strings.map(String::from).into_iter().collect();
        assert_eq!(heights(&matching(&names, &rows)), strings);
    }

    #[test]
    fn exact_keys_only() {
        let rows = [record(1), record(0)];
        let names = ["01", "+1", "1/child", "1 ", "00", "TAR_COMPLETE"]
            .map(String::from)
            .into_iter()
            .collect();
        assert!(matching(&names, &rows).is_empty());
        assert!(matching(&BTreeSet::new(), &rows).is_empty());
        assert!(heights(&matching(&names, &[])).is_empty());
    }

    #[test]
    fn duplicates_keep_pointer_order() {
        let mut rows = [record(42), record(0), record(1), record(42)];
        rows[3].descriptor = [0; 3];
        let names = (1..=50).map(|i| i.to_string()).collect();
        let selected = matching(&names, &rows);
        assert_eq!(heights(&selected), ["42", "1", "42"]);
        for (i, j) in [0, 2, 3].into_iter().enumerate() {
            assert!(std::ptr::eq(selected[i], &rows[j]));
        }
    }
}
