//! Node #115 `vaultSummaries` response body.
//!
//! The handler arm hands the summary vector straight to the response builder (there is no
//! error variant). The builder writes one JSON array of objects with seven fields in a fixed
//! order. Evidence: `research/work-items/RE-012-node115-vault-summaries-response/`.
use std::collections::BTreeSet;
use std::io::{self, Write};

use node115_replica_response_json::entry::write_quoted_text;

use super::wire_amount;

/// JSON keys in the order the record writer emits them.
pub const VAULT_SUMMARY_FIELDS: [&str; 7] = [
    "name",
    "vaultAddress",
    "leader",
    "tvl",
    "isClosed",
    "relationship",
    "createTimeMillis",
];

/// How a vault relates to other vaults. Written as `{"type":...}`, with the parent's
/// children under `"data"`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum VaultRelationship {
    #[default]
    Normal,
    Child,
    /// Child vault addresses, emitted in ascending byte order.
    Parent {
        child_addresses: BTreeSet<[u8; 20]>,
    },
}

/// One summary record as supplied by the vault-summary cache.
#[derive(Clone, Debug, PartialEq)]
pub struct VaultSummary {
    pub name: String,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub is_closed: bool,
    pub relationship: VaultRelationship,
    pub create_time_millis: u64,
}

// A JSON string of "0x" followed by every nibble in lowercase, leading zeros kept.
fn write_address(out: &mut impl Write, bytes: &[u8; 20]) -> io::Result<()> {
    out.write_all(br#""0x"#)?;
    for byte in bytes {
        write!(out, "{byte:02x}")?;
    }
    out.write_all(b"\"")
}

impl VaultRelationship {
    /// Emit the tagged relationship object.
    pub fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        let child_addresses = match self {
            Self::Normal => return out.write_all(br#"{"type":"normal"}"#),
            Self::Child => return out.write_all(br#"{"type":"child"}"#),
            Self::Parent { child_addresses } => child_addresses,
        };
        out.write_all(br#"{"type":"parent","data":{"childAddresses":["#)?;
        for (i, address) in child_addresses.iter().enumerate() {
            if i != 0 {
                out.write_all(b",")?;
            }
            write_address(out, address)?;
        }
        out.write_all(b"]}}")
    }
}

impl VaultSummary {
    /// Emit one compact JSON object.
    pub fn write_json(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(br#"{"name":"#)?;
        write_quoted_text(out, &self.name)?;
        out.write_all(br#","vaultAddress":"#)?;
        write_address(out, &self.vault_address)?;
        out.write_all(br#","leader":"#)?;
        write_address(out, &self.leader)?;
        write!(
            out,
            r#","tvl":"{}","isClosed":{}"#,
            wire_amount(self.tvl),
            self.is_closed
        )?;
        out.write_all(br#","relationship":"#)?;
        self.relationship.write_json(out)?;
        write!(out, r#","createTimeMillis":{}}}"#, self.create_time_millis)
    }
}

/// Emit the complete response body: `[]` when empty, otherwise the records separated by `,`.
pub fn write_vault_summaries(out: &mut impl Write, summaries: &[VaultSummary]) -> io::Result<()> {
    out.write_all(b"[")?;
    for (i, summary) in summaries.iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        summary.write_json(out)?;
    }
    out.write_all(b"]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(first: u8, last: u8) -> [u8; 20] {
        let mut bytes = [0x11; 20];
        bytes[0] = first;
        bytes[19] = last;
        bytes
    }

    fn hex(first: &str, last: &str) -> String {
        format!("0x{first}{}{last}", "11".repeat(18))
    }

    fn summary(name: &str, tvl: f64, relationship: VaultRelationship) -> VaultSummary {
        VaultSummary {
            name: name.into(),
            vault_address: address(0x00, 0xab),
            leader: address(0x0f, 0xff),
            tvl,
            is_closed: false,
            relationship,
            create_time_millis: 1_700_000_000_123,
        }
    }

    fn render(summaries: &[VaultSummary]) -> String {
        let mut out = Vec::new();
        write_vault_summaries(&mut out, summaries).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn relationship(value: &VaultRelationship) -> String {
        let mut out = Vec::new();
        value.write_json(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn empty_vector_is_an_empty_array() {
        assert_eq!(render(&[]), "[]");
    }

    #[test]
    fn writes_one_record_with_native_order_and_types() {
        let mut record = summary("HLP", -0.0, VaultRelationship::Normal);
        record.is_closed = true;
        record.create_time_millis = u64::MAX;
        let expected = format!(
            r#"[{{"name":"HLP","vaultAddress":"{}","leader":"{}","tvl":"0.0","isClosed":true,"relationship":{{"type":"normal"}},"createTimeMillis":18446744073709551615}}]"#,
            hex("00", "ab"),
            hex("0f", "ff"),
        );
        assert_eq!(render(&[record]), expected);
    }

    #[test]
    fn separates_records_and_trims_amounts() {
        let records = [
            summary("a", 1234.5, VaultRelationship::Child),
            summary("b", 0.1 + 0.2, VaultRelationship::Normal),
            summary("c", 100.0, VaultRelationship::Normal),
        ];
        let text = render(&records);
        assert!(text.starts_with(r#"[{"name":"a","#));
        assert_eq!(text.matches(r#"},{"name":"#).count(), 2);
        for tvl in [r#""tvl":"1234.5""#, r#""tvl":"0.3""#, r#""tvl":"100.0""#] {
            assert!(text.contains(tvl), "{tvl} missing from {text}");
        }
        assert!(
            text.contains(r#""relationship":{"type":"child"},"createTimeMillis":1700000000123}"#)
        );
        assert!(text.ends_with("}]"));
    }

    #[test]
    fn relationship_variants_and_sorted_children() {
        assert_eq!(
            relationship(&VaultRelationship::Normal),
            r#"{"type":"normal"}"#
        );
        assert_eq!(
            relationship(&VaultRelationship::Child),
            r#"{"type":"child"}"#
        );
        let empty = VaultRelationship::Parent {
            child_addresses: BTreeSet::new(),
        };
        assert_eq!(
            relationship(&empty),
            r#"{"type":"parent","data":{"childAddresses":[]}}"#
        );
        let children = BTreeSet::from([
            address(0xff, 0x01),
            address(0x00, 0x02),
            address(0x00, 0x01),
        ]);
        let parent = VaultRelationship::Parent {
            child_addresses: children,
        };
        let expected = format!(
            r#"{{"type":"parent","data":{{"childAddresses":["{}","{}","{}"]}}}}"#,
            hex("00", "01"),
            hex("00", "02"),
            hex("ff", "01"),
        );
        assert_eq!(relationship(&parent), expected);
    }

    #[test]
    fn escapes_names_like_the_native_string_writer() {
        let record = summary(
            "q\"b\\n\n\u{1f}\u{7f}\u{e9}",
            1.0,
            VaultRelationship::Normal,
        );
        let text = render(&[record]);
        assert!(
            text.starts_with("[{\"name\":\"q\\\"b\\\\n\\n\\u001f\u{7f}\u{e9}\",\"vaultAddress\"")
        );
    }

    #[test]
    fn keeps_leading_zero_nibbles() {
        let mut record = summary("z", 1.0, VaultRelationship::Normal);
        record.vault_address = [0; 20];
        let text = render(&[record]);
        assert!(text.contains(&format!(r#""vaultAddress":"0x{}""#, "0".repeat(40))));
    }
}
