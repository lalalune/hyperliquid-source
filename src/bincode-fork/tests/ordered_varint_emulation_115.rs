//! Varint writers with a byte-order argument against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-ordered-varint-emulation/verify.py, which runs
//! 0x2935e30 (u64) and 0x2935c50 (u32) with the growth helpers 0x231e050 and 0x231dc90 in
//! tools/x86_115.py, with the byte-order register set to 0 and to 1. Each row fixes bytes, length,
//! capacity and every allocation request, including rows where the n-th request is refused. Order 0 is
//! replayed with `standard()`, order 1 with `standard().with_big_endian()`. This file has one test, so
//! the allocator sees only its requests.
//!
//! For 0x141e264 compare the prefix and request trace before refusing growth.
//! The default writer returns an error. The node writer must abort in a child.

#[path = "support/growth.rs"]
pub mod growth;

use bincode_fork::standard;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-ordered-varint-emulation/vectors.tsv");

fn vec_row(row: &growth::Row<'_>) {
    let f = &row.fields;
    let value: u64 = f[1].parse().unwrap();
    let config = match f[2] {
        "0" => standard(),
        "1" => standard().with_big_endian(),
        other => panic!("unknown byte order {other}"),
    };
    let prefill: usize = f[3].parse().unwrap();
    let free: usize = f[4].parse().unwrap();
    row.encode(prefill, free, 5, config, |enc| match f[0] {
        "u64" => enc.write_u64(value),
        "u32" => enc.write_u32(u32::try_from(value).unwrap()),
        other => panic!("unknown row kind {other}"),
    });
}

#[test]
fn ordered_varint_writers_match_node115_in_both_byte_orders() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tvalue\torder\tprefill\tfree\trefuse\toutcome\tcap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    for row in growth::rows(lines) {
        let f = &row.fields;
        assert_eq!(f.len(), 11, "{f:?}");
        vec_row(&row);
        *seen
            .entry(format!("{}/{}:{}", f[0], f[2], f[6]))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(
        counts.join(" "),
        "u32/0:ok=220 u32/0:refused=60 u32/1:ok=220 u32/1:refused=60 \
         u64/0:ok=286 u64/0:refused=120 u64/1:ok=286 u64/1:refused=120"
    );
}
