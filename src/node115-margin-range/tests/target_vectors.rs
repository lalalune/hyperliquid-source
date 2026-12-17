//! Target-grounded and adversarial tests for node #115 flat margin-table range
//! selection (0x3cd80d0..0x3cd8292 + 0x4550ee0..0x4550fc4;
//! target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

use std::io::Write;
use std::process::{Command, Stdio};

use node115_margin_range::{InvalidView, MarginRange, Ring, Row, SelectedRow};

fn make_row(key: u64, offset: u64, divisor: u8, tag: u8) -> Row {
    let mut row = [tag; 40];
    row[0..8].copy_from_slice(&key.to_le_bytes());
    row[24..32].copy_from_slice(&offset.to_le_bytes());
    row[32] = divisor;
    row
}

fn row_hex(row: &Row) -> String {
    row.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_bin(args: &[&str], stdin_bytes: &[u8]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_margin-range"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn margin-range binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_bytes)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait margin-range");
    (out.status.code(), out.stdout, out.stderr)
}

#[test]
fn empty_backing_bounds_and_queries() {
    let ring = Ring::new(&[], 0, 0).expect("empty backing head=0 live=0 valid");
    for exposure in [0u64, 1, u64::MAX] {
        assert_eq!(
            ring.through(exposure),
            MarginRange {
                included_count: 0,
                first: &[],
                second: &[],
                selected: None,
            }
        );
    }
    assert_eq!(Ring::new(&[], 1, 0).unwrap_err(), InvalidView::Bounds);
    assert_eq!(Ring::new(&[], 0, 1).unwrap_err(), InvalidView::Bounds);
    assert_eq!(Ring::new(&[], usize::MAX, 0).unwrap_err(), InvalidView::Bounds);
}

#[test]
fn nonempty_zero_live_requires_canonical_head_and_ignores_inactive_order() {
    // Unsorted inactive rows are allowed when live == 0
    let rows = [
        make_row(999, 1, 10, 0xaa),
        make_row(1, 2, 20, 0xbb),
    ];
    for head in [0usize, 1] {
        let ring = Ring::new(&rows, head, 0).expect("canonical head with live=0");
        let range = ring.through(u64::MAX);
        assert_eq!(range.included_count, 0);
        assert!(range.first.is_empty());
        assert!(range.second.is_empty());
        assert_eq!(range.selected, None);
    }
    assert_eq!(Ring::new(&rows, 2, 0).unwrap_err(), InvalidView::Bounds);
    assert_eq!(Ring::new(&rows, 0, 3).unwrap_err(), InvalidView::Bounds);
}

#[test]
fn bounds_checked_before_order_on_unsorted_backing() {
    let unsorted = [make_row(50, 0, 1, 0), make_row(10, 0, 1, 0)];
    assert_eq!(Ring::new(&unsorted, 2, 2).unwrap_err(), InvalidView::Bounds);
    assert_eq!(Ring::new(&unsorted, 0, 3).unwrap_err(), InvalidView::Bounds);
    assert_eq!(Ring::new(&unsorted, 0, 2).unwrap_err(), InvalidView::Order);
}

#[test]
fn wrapped_ring_upper_bound_ignores_inactive_gap_and_preserves_bytes() {
    // Physical backing (cap = 5), head = 3, live = 4:
    // logical 0 -> phys 3 (key 100)
    // logical 1 -> phys 4 (key 200)
    // logical 2 -> phys 0 (key 300)
    // logical 3 -> phys 1 (key 500)
    // inactive  -> phys 2 (key u64::MAX, arbitrary garbage)
    let rows = [
        make_row(300, 30, 3, 0x33),
        make_row(500, 50, 5, 0x55),
        make_row(u64::MAX, 0xdead, 0xff, 0xee),
        make_row(100, 10, 0, 0x11), // divisor 0 explicitly allowed
        make_row(200, 20, 2, 0x22),
    ];
    let ring = Ring::new(&rows, 3, 4).expect("wrapped sorted ring");

    // Below minimum key -> empty selection
    let none = ring.through(99);
    assert_eq!(none.included_count, 0);
    assert!(none.first.is_empty());
    assert!(none.second.is_empty());
    assert_eq!(none.selected, None);

    // Exact match on first row with divisor == 0
    let first_only = ring.through(100);
    assert_eq!(first_only.included_count, 1);
    assert_eq!(first_only.first, &rows[3..4]);
    assert_eq!(first_only.second, &rows[0..0]);
    assert_eq!(
        first_only.selected,
        Some(SelectedRow {
            logical_index: 0,
            physical_index: 3,
            row: &rows[3],
            key: 100,
            offset: 10,
            divisor: 0,
        })
    );

    // Query spanning wrap seam: includes logical 0,1,2 -> first=[3..5], second=[0..1]
    let across = ring.through(499);
    assert_eq!(across.included_count, 3);
    assert_eq!(across.first, &rows[3..5]);
    assert_eq!(across.second, &rows[0..1]);
    assert_eq!(
        across.selected,
        Some(SelectedRow {
            logical_index: 2,
            physical_index: 0,
            row: &rows[0],
            key: 300,
            offset: 30,
            divisor: 3,
        })
    );

    // Query >= max key includes all 4 live rows
    let all = ring.through(u64::MAX);
    assert_eq!(all.included_count, 4);
    assert_eq!(all.first, &rows[3..5]);
    assert_eq!(all.second, &rows[0..2]);
    assert_eq!(all.selected.unwrap().physical_index, 1);
    assert_eq!(all.selected.unwrap().logical_index, 3);
}

#[test]
fn duplicate_keys_across_wrap_seam_select_final_logical_row() {
    // cap = 4, head = 2, live = 4: logical keys [0, 777, 777, 777]
    // logical 0 -> phys 2 (key 0)
    // logical 1 -> phys 3 (key 777, offset 11, div 1)
    // logical 2 -> phys 0 (key 777, offset 22, div 2)
    // logical 3 -> phys 1 (key 777, offset 33, div 3)
    let rows = [
        make_row(777, 22, 2, 0xa2),
        make_row(777, 33, 3, 0xa3),
        make_row(0, 0, 0, 0xa0),
        make_row(777, 11, 1, 0xa1),
    ];
    let ring = Ring::new(&rows, 2, 4).expect("duplicate keys across seam valid");
    let res = ring.through(777);
    assert_eq!(res.included_count, 4);
    assert_eq!(res.first, &rows[2..4]);
    assert_eq!(res.second, &rows[0..2]);
    assert_eq!(
        res.selected,
        Some(SelectedRow {
            logical_index: 3,
            physical_index: 1,
            row: &rows[1],
            key: 777,
            offset: 33,
            divisor: 3,
        })
    );
}

#[test]
fn order_violation_across_wrap_seam_is_rejected() {
    // logical 0 -> phys 2 (key 100), logical 1 -> phys 0 (key 99) -> out of order
    let rows = [
        make_row(99, 1, 1, 0),
        make_row(0, 0, 0, 0),
        make_row(100, 2, 2, 0),
    ];
    assert_eq!(Ring::new(&rows, 2, 2).unwrap_err(), InvalidView::Order);
}

#[test]
fn u64_extremes_and_binary_transport_roundtrip() {
    let r0 = make_row(0, 0, 0, 0x01);
    let rmax = make_row(u64::MAX, u64::MAX, 255, 0xfe);
    let rows_str = format!("{},{}", row_hex(&rmax), row_hex(&r0));
    // head=1, live=2 => logical 0 is r0 (key 0), logical 1 is rmax (key u64::MAX)
    let input = format!(
        "empty\t0\t0\t0\t-\n\
         wrap_max\t1\t2\t{}\t{}\n\
         bad_bounds\t2\t2\t0\t{}\n\
         bad_order\t0\t2\t0\t{}\n",
        u64::MAX,
        rows_str,
        rows_str,
        rows_str,
    );
    let (code, stdout, stderr) = run_bin(&[], input.as_bytes());
    assert_eq!(code, Some(0), "stderr={}", String::from_utf8_lossy(&stderr));
    let out = String::from_utf8(stdout).expect("utf8 stdout");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "empty\tok\t0\t0\t0\t-\t-\t-\t-\t-\t-\t-");
    assert_eq!(
        lines[1],
        format!(
            "wrap_max\tok\t2\t1\t1\t1\t0\t{}\t{}\t255\t{}\t{}",
            u64::MAX,
            u64::MAX,
            row_hex(&r0),
            row_hex(&rmax),
        )
    );
    assert_eq!(lines[2], "bad_bounds\terr\tbounds");
    assert_eq!(lines[3], "bad_order\terr\torder");
}

#[test]
fn binary_transport_rejects_malformed_inputs_with_exit_2_and_empty_stdout() {
    let valid_row = row_hex(&make_row(0xab, 0xcd, 0xef, 0xaa));
    let bad_inputs: Vec<(&str, &[&str], Vec<u8>)> = vec![
        ("extra_arg", &["--extra"], b"".to_vec()),
        ("missing_lf", &[], b"id1\t0\t0\t0\t-".to_vec()),
        ("crlf", &[], b"id1\t0\t0\t0\t-\r\n".to_vec()),
        ("nul_byte", &[], b"id1\t0\t0\t0\t-\0\n".to_vec()),
        ("dup_id", &[], b"dup\t0\t0\t0\t-\ndup\t0\t0\t0\t-\n".to_vec()),
        ("leading_zero", &[], b"lz\t01\t0\t0\t-\n".to_vec()),
        ("uppercase_hex", &[], format!("up\t0\t1\t0\t{}\n", valid_row.to_uppercase()).into_bytes()),
        ("short_hex", &[], format!("sh\t0\t1\t0\t{}\n", &valid_row[..78]).into_bytes()),
        ("extra_field", &[], b"ef\t0\t0\t0\t-\textra\n".to_vec()),
    ];
    for (label, args, payload) in bad_inputs {
        let (code, stdout, _stderr) = run_bin(args, &payload);
        assert_eq!(code, Some(2), "case {label} must exit 2");
        assert!(stdout.is_empty(), "case {label} must emit no stdout");
    }
}
