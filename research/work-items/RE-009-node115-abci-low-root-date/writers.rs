#![forbid(unsafe_code)]
use chrono::{Datelike, NaiveDate};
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
pub fn date(value: &NaiveDate, node: &mut Node) -> Result<(), Error> {
    let bytes = value.num_days_from_ce().to_le_bytes();
    let Node::Leaf(out) = node else {
        return Err(Error::NotLeaf);
    };
    if let Err(e) = out.write_all(&bytes) {
        eprintln!("hash error: {e}");
    }
    Ok(())
}
fn main() {
    std::hint::black_box(date as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use root_writers::Digest;

    #[test]
    fn epoch_and_leap_boundaries() {
        let cases: [(i32, u32, u32, i32); 9] = [
            (-399, 1, 1, 1 - 146_097),
            (0, 1, 1, -365),
            (0, 12, 31, 0),
            (1, 1, 1, 1),
            (1900, 2, 28, 693654),
            (1900, 3, 1, 693655),
            (1970, 1, 1, 719163),
            (2000, 2, 29, 730179),
            (2000, 3, 1, 730180),
        ];
        for (year, month, day, expected) in cases {
            let input = NaiveDate::from_ymd_opt(year, month, day).unwrap();
            let mut node = Node::Leaf(Box::new(Writer::with_capacity(5, Digest::default())));
            date(&input, &mut node).unwrap();
            let Node::Leaf(out) = node else {
                unreachable!()
            };
            assert_eq!(out.buffer(), expected.to_le_bytes());
        }
    }

    #[test]
    fn rejects_branch_and_invalid_date() {
        assert!(NaiveDate::from_ymd_opt(1900, 2, 29).is_none());
        let mut branch = Node::Children(Vec::new());
        assert_eq!(date(&NaiveDate::MIN, &mut branch), Err(Error::NotLeaf));
        assert_eq!(date(&NaiveDate::MAX, &mut branch), Err(Error::NotLeaf));
    }
}
