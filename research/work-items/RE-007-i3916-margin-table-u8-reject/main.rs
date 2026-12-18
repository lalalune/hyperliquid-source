//! Clean-room model of the node 115 margin table rows: (MarginTableId, MarginTable) pairs read
//! with rmp_serde. MarginTable deserializes through MarginTableSerde (serde from). MIT licensed.
use node115_risk_margin_table_serde::MarginTable;
use serde::Deserialize;

/// Stand-in for the row key; only the MarginTable element matters to the compared function.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginTableId(pub u64);

#[inline(never)]
pub fn rows(b: &[u8]) -> Option<Vec<(MarginTableId, MarginTable)>> { rmp_serde::from_slice(b).ok() }

fn main() {
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    let n = rows(&v).map(|r| r.len()).unwrap_or(0);
    std::process::exit(n as i32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_one_row() {
        let bytes = [0x91, 0x92, 7, 0x93, 0xa1, 0x78, 0x91, 0x93, 1, 20, 3, 42];
        let r = rows(&bytes).expect("decodes");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, MarginTableId(7));
        assert_eq!(r[0].1.description, "x");
        assert_eq!(r[0].1.collateral_token, 42);
    }

    #[test]
    fn a_byte_string_row_is_rejected() {
        // rmp_serde visits a bin row as a sequence of u8 values (allow_bytes is false for tuples); no element accepts a u8.
        assert!(rows(&[0x91, 0xc4, 2, 7, 9]).is_none());
        assert!(rows(&[0x91, 0x92, 7]).is_none());
    }
}
