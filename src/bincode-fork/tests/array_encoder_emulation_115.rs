//! Array and u32 encoder leaves against rows interpreted from node #115.
//!
//! Rows come from research/work-items/RE-005-i3907-array-encoder-emulation/verify.py, which runs 13
//! encoder bodies in tools/x86_115.py: the u32, [u64; 4], [u8; 20] and [u8; 32] size encoders on a
//! counter held inline (`EncoderImpl<SizeWriter>`) or behind a pointer (`EncoderImpl<&mut SizeWriter>`),
//! the byte-order u64 size writer 0x29360e0 in both orders, and the [u8; 20] / [u8; 32] writers of both
//! code units on a Vec<u8>. Counting rows fix the counter after the call; vector rows fix bytes, length,
//! capacity and every allocation request, including rows where the n-th request is refused. This file
//! has one test, so the allocator sees only its requests.
//!
//! The default counter returns an error. The node writer panics on the same addition.
//! For 0x141e264 compare the prefix and request trace before refusing growth.
//! The default writer returns an error. The node writer must abort in a child.

#[path = "support/growth.rs"]
pub mod growth;
#[path = "support/size.rs"]
mod size;

use bincode_fork::{Configuration, Encode, EncodeError, EncoderImpl, SizeWriter, Writer, standard};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-array-encoder-emulation/vectors.tsv");

/// The array operand the target was given: bytes 0x10, 0x11, ...
fn pattern<const N: usize>() -> [u8; N] {
    std::array::from_fn(|i| 0x10 + i as u8)
}

fn array4(text: &str) -> [u64; 4] {
    let v: Vec<u64> = text.split(',').map(|x| x.parse().unwrap()).collect();
    v.try_into().unwrap()
}

fn encode_into<W: Writer>(f: &[&str], enc: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
    match f[0] {
        "u32_size_ref" => u32::try_from(f[1].parse::<u64>().unwrap())
            .unwrap()
            .encode(enc),
        "u64x4_size_ref" | "u64x4_size" | "u64x4_size_b" => array4(f[1]).encode(enc),
        "u8x20_size" => pattern::<20>().encode(enc),
        "u8x32_size" | "u8x32_size_b" | "u8x32_size_ref" => pattern::<32>().encode(enc),
        "u64_size_ord" => enc.write_u64(f[1].parse().unwrap()),
        other => panic!("unknown row kind {other}"),
    }
}

fn size_row(f: &[&str]) {
    let start: u64 = f[3].parse().unwrap();
    let config: Configuration = match f[2] {
        "-" | "0" => standard(),
        "1" => standard().with_big_endian(),
        other => panic!("unknown order {other}"),
    };
    let after = if f[0].ends_with("_ref") || f[0] == "u64_size_ord" {
        // The encoder holds a pointer to the counter (0x5822160, 0x58222e0, 0x5822460), or the
        // counter is passed directly (0x29360e0).
        let mut sw = SizeWriter::with_initial(start);
        let mut enc = EncoderImpl::new(&mut sw, config);
        size::check(f[6], || encode_into(f, &mut enc));
        sw.bytes_written
    } else {
        // The counter sits inside the encoder at +0x10.
        let mut enc = EncoderImpl::new(SizeWriter::with_initial(start), config);
        size::check(f[6], || encode_into(f, &mut enc));
        enc.into_writer().bytes_written
    };
    assert_eq!(after.to_string(), f[8], "counter {f:?}");
}

fn vec_row(row: &growth::Row<'_>) {
    let f = &row.fields;
    let prefill: usize = f[3].parse().unwrap();
    let free: usize = f[4].parse().unwrap();
    row.encode(prefill, free, 5, standard(), |enc| match f[0] {
        "u8x20_vec" | "u8x20_vec_b" => pattern::<20>().encode(enc),
        "u8x32_vec" | "u8x32_vec_b" => pattern::<32>().encode(enc),
        other => panic!("unknown row kind {other}"),
    });
}

#[test]
fn array_and_u32_encoders_match_node115_counter_bytes_capacity_and_allocations() {
    let mut lines = ROWS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "fn\tinput\torder\tstart\tfree\trefuse\toutcome\tlocation\tcount_or_cap\tlen\tbytes\trequests"
    );
    let mut seen = std::collections::BTreeMap::<(String, String), usize>::new();
    for row in growth::rows(lines) {
        let f = &row.fields;
        assert_eq!(f.len(), 12, "{f:?}");
        if f[0].contains("_vec") {
            vec_row(&row);
        } else {
            size_row(f);
        }
        *seen
            .entry((f[0].to_string(), f[6].to_string()))
            .or_default() += 1;
    }
    let counts: Vec<String> = seen
        .iter()
        .map(|((k, o), n)| format!("{k}:{o}={n}"))
        .collect();
    assert_eq!(
        counts.join(" "),
        "u32_size_ref:ok=50 u32_size_ref:overflow=22 u64_size_ord:ok=80 u64_size_ord:overflow=64 \
         u64x4_size:ok=101 u64x4_size:overflow=94 u64x4_size_b:ok=101 u64x4_size_b:overflow=94 \
         u64x4_size_ref:ok=101 u64x4_size_ref:overflow=94 u8x20_size:ok=4 u8x20_size:overflow=3 \
         u8x20_vec:ok=44 u8x20_vec:refused=40 u8x20_vec_b:ok=44 u8x20_vec_b:refused=40 \
         u8x32_size:ok=4 u8x32_size:overflow=3 u8x32_size_b:ok=4 u8x32_size_b:overflow=3 \
         u8x32_size_ref:ok=4 u8x32_size_ref:overflow=3 u8x32_vec:ok=68 u8x32_vec:refused=64 \
         u8x32_vec_b:ok=68 u8x32_vec_b:refused=64"
    );
}
