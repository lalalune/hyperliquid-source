//! Scalar varint encoders against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py, which runs
//! 0x5822850 (u64), 0x5822b90 (usize) and 0x58220e0 (u32) on the size-counting writer, and 0x5822910
//! with 0x5963a10 and 0x5963650 on a Vec<u8>, in tools/x86_115.py. Counting rows fix the counter after
//! the call; byte-vector rows fix bytes, length, capacity and every allocation request, including rows
//! where the n-th request is refused. This file has one test, so the allocator sees only its requests.
//!
//! The default counter returns an error. The node writer panics on the same addition.
//! For 0x141e264 compare the prefix and request trace before refusing growth.
//! The default writer returns an error. The node writer must abort in a child.

#[path = "support/growth.rs"]
pub mod growth;
#[path = "support/size.rs"]
mod size;

use bincode_fork::{Encode, EncoderImpl, SizeWriter, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-scalar-encoder-emulation/vectors.tsv");

fn size_row(f: &[&str]) {
    let value: u64 = f[1].parse().unwrap();
    let start: u64 = f[2].parse().unwrap();
    let mut sw = SizeWriter::with_initial(start);
    let mut enc = EncoderImpl::new(&mut sw, standard());
    size::check(f[5], || match f[0] {
        "size_u64" => enc.write_u64(value),
        "size_usize" => enc.write_usize(value as usize),
        "size_u32" => u32::try_from(value).unwrap().encode(&mut enc),
        other => panic!("unknown row kind {other}"),
    });
    assert_eq!(sw.bytes_written.to_string(), f[6], "counter {f:?}");
}

fn vec_row(row: &growth::Row<'_>) {
    let f = &row.fields;
    let value: u64 = f[1].parse().unwrap();
    let prefill: usize = f[2].parse().unwrap();
    let free: usize = f[3].parse().unwrap();
    row.encode(prefill, free, 4, standard(), |enc| enc.write_u64(value));
}

#[test]
fn scalar_varint_encoders_match_node115_counter_bytes_capacity_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tvalue\tstart\tfree\trefuse\toutcome\tcount_or_cap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<(String, String), usize>::new();
    for row in growth::rows(lines) {
        let f = &row.fields;
        assert_eq!(f.len(), 10, "{f:?}");
        if f[0] == "vec_u64" {
            vec_row(&row);
        } else {
            size_row(f);
        }
        *seen
            .entry((f[0].to_string(), f[5].to_string()))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen
        .iter()
        .map(|((k, o), n)| format!("{k}:{o}={n}"))
        .collect();
    assert_eq!(
        counts.join(" "),
        "size_u32:ok=66 size_u32:overflow=22 size_u64:ok=78 size_u64:overflow=43 \
         size_usize:ok=78 size_usize:overflow=43 vec_u64:ok=242 vec_u64:refused=104"
    );
}
