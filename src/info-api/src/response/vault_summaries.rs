//! Node #115 `vaultSummaries` response body and the small-vault summary cache behind it.
//!
//! The handler arm hands the summary vector straight to the response builder (there is no
//! error variant). The builder writes one JSON array of objects with seven fields in a fixed
//! order. Evidence: `research/work-items/RE-012-node115-vault-summaries-response/`.
//!
//! The vector comes from a cache of 0x78-byte records. The handler compares the vault count
//! with the cached record count and rebuilds the cache only when they differ, then reads it
//! under its shared lock through a filter and a field-by-field clone. Evidence:
//! `research/work-items/RE-012-node115-vault-summaries-cache-read/`.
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
pub(crate) fn write_address(out: &mut impl Write, bytes: &[u8; 20]) -> io::Result<()> {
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

/// Milliseconds subtracted from the request time before the leader-less creation filter
/// (`sub rcx, 0x6ddd00` at `0x29696c8`).
pub const RECENT_CREATION_WINDOW_MILLIS: u64 = 7_200_000;

/// Divisor that turns the signed vault equity into `tvl` when the cache is built (`divsd` at
/// `0x2ed7a4c` reads the f64 at `0x4599a0`).
pub const TVL_SCALE: f64 = 1_000_000.0;

/// Creation cutoff for a request without `leader`.
///
/// `now_unix_millis` is the wall clock in whole Unix milliseconds floored at zero: the handler
/// reads `Utc::now` through `0x1629690` and inlines the base `unix_millis` conversion
/// (`0x2969629..0x29696c4`). Subtracting the window saturates at zero (`cmovb` at `0x29696cf`).
pub fn creation_cutoff(now_unix_millis: u64) -> u64 {
    now_unix_millis.saturating_sub(RECENT_CREATION_WINDOW_MILLIS)
}

/// `tvl` of a cache record: the signed vault equity rounded to f64, divided by one million.
pub fn tvl_from_equity(equity: i64) -> f64 {
    equity as f64 / TVL_SCALE
}

/// The vault fields the cache builder (`0x2ed78c0`) reads for one record.
#[derive(Clone, Copy, Debug)]
pub struct VaultSummarySource<'a> {
    pub name: &'a str,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub is_closed: bool,
    pub relationship: &'a VaultRelationship,
    /// Creation time in whole Unix milliseconds floored at zero: the base `unix_millis`
    /// conversion, inlined at `0x2ed79a0..0x2ed7a47`.
    pub create_time_millis: u64,
}

impl VaultSummary {
    /// Build one cache record. Every field is copied or cloned except `tvl`, which comes from
    /// the equity the builder computes for this vault (`0x44aad40` through GOT `0x64e7920`).
    pub fn from_source(source: &VaultSummarySource<'_>, equity: i64) -> Self {
        Self {
            name: source.name.to_owned(),
            vault_address: source.vault_address,
            leader: source.leader,
            tvl: tvl_from_equity(equity),
            is_closed: source.is_closed,
            relationship: source.relationship.clone(),
            create_time_millis: source.create_time_millis,
        }
    }
}

/// The records a `vaultSummaries` request returns from the cache, in cache order.
///
/// With a leader, a record is kept when its 20-byte leader equals the requested address; its
/// creation time is not checked. Without one, a record is kept when its creation time is at
/// least `cutoff_millis` (unsigned). Kept records are cloned; no field is recomputed.
pub fn select_vault_summaries(
    cache: &[VaultSummary],
    leader: Option<&[u8; 20]>,
    cutoff_millis: u64,
) -> Vec<VaultSummary> {
    cache
        .iter()
        .filter(|summary| match leader {
            Some(leader) => summary.leader == *leader,
            None => summary.create_time_millis >= cutoff_millis,
        })
        .cloned()
        .collect()
}

/// The small-vault summary cache: one record vector, replaced as a whole.
///
/// It is created once, at startup, holding a complete build (`from_startup_build`); there is no
/// unbuilt state. A request runs `num_vaults`, `small_vault_summaries_get_len`, and on a count
/// mismatch `compute_small_vault_summaries` and `small_vault_summaries_update`, then reads the
/// clock and runs `small_vault_summaries_get`.
#[derive(Clone, Debug, PartialEq)]
pub struct VaultSummaryCache {
    summaries: Vec<VaultSummary>,
}

impl VaultSummaryCache {
    /// The cache as node startup creates it, holding `summaries`, a complete build. Both #115
    /// init futures (`0x2aeaef0`, `0x2cb6500`) poll the inner `compute_small_vault_summaries`
    /// future (vtable `0x6442ac0`, poll `0x2979c10` -> `0x29b1d20` -> builder `0x2a58040`, the
    /// builder a request runs on a count mismatch) and pass its Ready vector unchanged to the
    /// constructor `0x2504af0`, which stores it as the record vector (`C + 0x6b0`). An empty
    /// vector stands for a startup build that produced no records.
    pub fn from_startup_build(summaries: Vec<VaultSummary>) -> Self {
        Self { summaries }
    }

    pub fn summaries(&self) -> &[VaultSummary] {
        &self.summaries
    }

    pub fn len(&self) -> usize {
        self.summaries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.summaries.is_empty()
    }

    /// Rebuild only when `vault_count` differs from the cached record count (`cmp rax, r12; je`
    /// at `0x29694b4`). An equal count keeps the old records, including their `tvl`. Returns
    /// whether the cache was rebuilt.
    pub fn refresh(
        &mut self,
        vault_count: usize,
        build: impl FnOnce() -> Vec<VaultSummary>,
    ) -> bool {
        if self.summaries.len() == vault_count {
            return false;
        }
        self.summaries = build();
        true
    }

    /// The filtered clone of the cached records (`0x2a4a560`).
    pub fn get(&self, leader: Option<&[u8; 20]>, cutoff_millis: u64) -> Vec<VaultSummary> {
        select_vault_summaries(&self.summaries, leader, cutoff_millis)
    }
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

    fn cached(leader: [u8; 20], create_time_millis: u64) -> VaultSummary {
        VaultSummary {
            leader,
            create_time_millis,
            ..summary("v", 1.0, VaultRelationship::Normal)
        }
    }

    #[test]
    fn creation_cutoff_saturates_at_zero() {
        assert_eq!(creation_cutoff(0), 0);
        assert_eq!(creation_cutoff(RECENT_CREATION_WINDOW_MILLIS), 0);
        assert_eq!(creation_cutoff(RECENT_CREATION_WINDOW_MILLIS + 1), 1);
        assert_eq!(creation_cutoff(u64::MAX), u64::MAX - 7_200_000);
    }

    #[test]
    fn leader_filter_ignores_creation_time() {
        let cache = [
            cached([1; 20], 0),
            cached([2; 20], u64::MAX),
            cached([1; 20], 5),
        ];
        let kept = select_vault_summaries(&cache, Some(&[1; 20]), u64::MAX);
        assert_eq!(kept, [cache[0].clone(), cache[2].clone()]);
        assert!(select_vault_summaries(&cache, Some(&[3; 20]), 0).is_empty());
    }

    #[test]
    fn leaderless_filter_keeps_records_at_or_after_the_cutoff() {
        let cache = [cached([1; 20], 9), cached([1; 20], 10), cached([1; 20], 11)];
        assert_eq!(
            select_vault_summaries(&cache, None, 10),
            cache[1..].to_vec()
        );
        assert_eq!(select_vault_summaries(&cache, None, 0), cache.to_vec());
        assert!(select_vault_summaries(&[], None, 0).is_empty());
    }

    #[test]
    fn equal_vault_count_keeps_stale_records() {
        let mut cache = VaultSummaryCache::from_startup_build(Vec::new());
        assert!(cache.is_empty());
        assert!(!cache.refresh(0, || unreachable!()));
        assert!(cache.refresh(2, || vec![cached([1; 20], 1), cached([2; 20], 2)]));
        assert!(!cache.refresh(2, || unreachable!()));
        assert_eq!(cache.len(), 2);
        assert!(cache.refresh(1, || vec![cached([3; 20], 3)]));
        assert_eq!(cache.get(None, 0), cache.summaries().to_vec());
    }

    #[test]
    fn builder_copies_fields_and_scales_equity() {
        let relationship = VaultRelationship::Parent {
            child_addresses: BTreeSet::from([[9; 20]]),
        };
        let source = VaultSummarySource {
            name: "Vault",
            vault_address: [4; 20],
            leader: [5; 20],
            is_closed: true,
            relationship: &relationship,
            create_time_millis: 42,
        };
        let record = VaultSummary::from_source(&source, -2_500_000);
        assert_eq!(record.tvl, -2.5);
        assert_eq!(
            (record.name.as_str(), record.vault_address, record.leader),
            ("Vault", [4; 20], [5; 20])
        );
        assert!(record.is_closed);
        assert_eq!(record.relationship, relationship);
        assert_eq!(record.create_time_millis, 42);
        // Emulated builder vector for i64::MIN (cache-read packet records.json).
        assert_eq!(tvl_from_equity(i64::MIN).to_bits(), 0xc2a0_c6f7_a0b5_ed8d);
    }

    #[test]
    fn keeps_leading_zero_nibbles() {
        let mut record = summary("z", 1.0, VaultRelationship::Normal);
        record.vault_address = [0; 20];
        let text = render(&[record]);
        assert!(text.contains(&format!(r#""vaultAddress":"0x{}""#, "0".repeat(40))));
    }
}
