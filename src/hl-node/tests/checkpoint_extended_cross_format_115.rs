//! #11359 cross-format equivalence: named MessagePack state-file extended root
//! projection (`Node115RootReport::from_state_file_extended`) vs materialized
//! #115 compact Exchange visitors (`Node115RootReport::from_compact_exchange_with_allocations`).
//!
//! Constructs identical populated multi-entry state across ALL 10 extended slots
//! (Exchange slots 19, 21, 22, 34, 35, 36, 40, 49, 52 + Locus child 4 `ust`) in
//! both formats and asserts 100% byte-for-byte `ReductionNode` & canonical
//! `encode_reduction_node` equality.
use hl_node::checkpoint_root::{Node115RootError, Node115RootReport, RootInputSource};
use node115_abci::abci_hash::{CaptureSlot, encode_reduction_node};
use node115_abci::state::{
    state_file::read_state_file,
    state_times::parse_time,
};
use std::collections::BTreeMap;

const NAMED_RMP: &[u8] =
    include_bytes!("../../../research/work-items/RE-012-i11358-pair23-A-named-inputs/named.rmp");
const EXTENDED_SLOTS: [usize; 9] = [19, 21, 22, 34, 35, 36, 40, 49, 52];
const HEIGHT: u64 = 30;

fn mp_str(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() + 3);
    if b.len() < 32 {
        out.push(0xa0 | (b.len() as u8));
    } else {
        out.push(0xd9);
        out.push(b.len() as u8);
    }
    out.extend_from_slice(b);
    out
}

fn mp_u64(v: u64) -> Vec<u8> {
    if v <= 0x7f {
        vec![v as u8]
    } else if v <= u8::MAX as u64 {
        vec![0xcc, v as u8]
    } else if v <= u16::MAX as u64 {
        let mut out = vec![0xcd];
        out.extend_from_slice(&(v as u16).to_be_bytes());
        out
    } else if v <= u32::MAX as u64 {
        let mut out = vec![0xce];
        out.extend_from_slice(&(v as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![0xcf];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
}

fn mp_i64(v: i64) -> Vec<u8> {
    if v >= 0 {
        mp_u64(v as u64)
    } else {
        let mut out = vec![0xd3];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
}

fn mp_f64_bits(bits: u64) -> Vec<u8> {
    let mut out = vec![0xcb];
    out.extend_from_slice(&bits.to_be_bytes());
    out
}

fn mp_bool(b: bool) -> Vec<u8> {
    vec![if b { 0xc3 } else { 0xc2 }]
}

fn mp_nil() -> Vec<u8> {
    vec![0xc0]
}

fn mp_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(items.len() < 16);
    out.push(0x90 | (items.len() as u8));
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn mp_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(entries.len() < 16);
    out.push(0x80 | (entries.len() as u8));
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

fn mp_addr(addr: &[u8; 20]) -> Vec<u8> {
    let hex: String = addr.iter().map(|b| format!("{b:02x}")).collect();
    mp_str(&format!("0x{hex}"))
}

fn write_word(buf: &mut [u8], at: usize, val: u64) {
    buf[at..at + 8].copy_from_slice(&val.to_le_bytes());
}

fn write_time(buf: &mut [u8], at: usize, text: &str) {
    let t = parse_time(text).unwrap();
    buf[at..at + 4].copy_from_slice(&t.date.packed.to_le_bytes());
    buf[at + 4..at + 8].copy_from_slice(&t.seconds_of_day.to_le_bytes());
    buf[at + 8..at + 12].copy_from_slice(&t.nanoseconds.to_le_bytes());
}

fn write_ring_header(image: &mut [u8], offset: usize, cap: u64, id: u64, head: u64, len: u64) {
    write_word(image, offset, cap);
    write_word(image, offset + 8, id);
    write_word(image, offset + 16, head);
    write_word(image, offset + 24, len);
}

fn make_btreeset_leaf(keys: &[[u8; 20]]) -> Vec<u8> {
    assert!((1..=11).contains(&keys.len()));
    let mut node = vec![0u8; 0xe8];
    // parent = 0 at +0..+8
    for (i, k) in keys.iter().enumerate() {
        node[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(k);
    }
    // edge = 0 at +0xe4..+0xe6, len at +0xe6..+0xe8
    node[0xe6..0xe8].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    node
}

#[test]
fn populated_named_state_file_matches_compact_exchange_visitors_across_all_ten_slots() {
    let a1 = [0x10u8; 20];
    let a2 = [0x20u8; 20];
    let s1 = [0x51u8; 20];
    let s2 = [0x52u8; 20];
    let t1 = "2024-07-15T08:09:10.500000000";
    let t2 = "2024-07-16T23:59:59";
    let t_epoch = "1970-01-01T00:00:00";

    // --- 1. Build named MessagePack fields for all 10 extended slots ---
    let f19 = mp_map(&[
        (mp_addr(&a2), mp_str("alice-2")),
        (mp_addr(&a1), mp_str("")),
    ]);
    let f21 = mp_map(&[
        (
            mp_addr(&a2),
            mp_map(&[(mp_str("t"), mp_str(t1)), (mp_str("n"), mp_u64(12))]),
        ),
        (mp_addr(&a1), mp_map(&[(mp_str("n"), mp_u64(3))])),
    ]);
    let f22 = mp_map(&[
        (
            mp_str("spot_to_range"),
            mp_map(&[
                (mp_u64(4), mp_nil()),
                (
                    mp_u64(9),
                    mp_map(&[
                        (mp_str("order_sz"), mp_u64(250)),
                        (
                            mp_str("points"),
                            mp_array(&[
                                mp_map(&[(mp_str("o"), mp_u64(77)), (mp_str("p"), mp_u64(1000))]),
                                mp_map(&[(mp_str("o"), mp_nil()), (mp_str("p"), mp_u64(2000))]),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            mp_str("ensure_order_bucket_guard"),
            mp_map(&[
                (mp_str("last_bucket"), mp_u64(10_512_000)),
                (mp_str("bucket_millis"), mp_u64(3_000)),
            ]),
        ),
    ]);
    let f34 = mp_map(&[
        (
            mp_addr(&a1),
            mp_map(&[
                (mp_str("g"), mp_u64(101)),
                (mp_str("t"), mp_u64(102)),
                (mp_str("b"), mp_bool(false)),
                (mp_str("T"), mp_str(t_epoch)),
            ]),
        ),
        (
            mp_addr(&a2),
            mp_map(&[
                (mp_str("g"), mp_u64(201)),
                (mp_str("t"), mp_u64(202)),
                (mp_str("b"), mp_bool(true)),
                (mp_str("T"), mp_str(t2)),
            ]),
        ),
    ]);
    let f35 = mp_map(&[(
        mp_str("user_to_multi_sig_signers"),
        mp_map(&[
            (
                mp_addr(&a1),
                mp_map(&[
                    (mp_str("authorizedUsers"), mp_array(&[])),
                    (mp_str("threshold"), mp_u64(0)),
                ]),
            ),
            (
                mp_addr(&a2),
                mp_map(&[
                    (
                        mp_str("authorizedUsers"),
                        mp_array(&[mp_addr(&s2), mp_addr(&s1)]),
                    ),
                    (mp_str("threshold"), mp_u64(2)),
                ]),
            ),
        ]),
    )]);
    let neg_zero = (-0.0f64).to_bits();
    let three_quarters = 0.75f64.to_bits();
    let one_five = 1.5f64.to_bits();
    let dur = 30.0f64.to_bits();
    let f36 = mp_map(&[
        (
            mp_u64(2),
            mp_map(&[
                (mp_str("spot"), mp_u64(20)),
                (mp_str("order_ntl"), mp_u64(400)),
                (mp_str("max_px"), mp_f64_bits(neg_zero)),
                (
                    mp_str("ema"),
                    mp_map(&[
                        (mp_str("num"), mp_f64_bits(three_quarters)),
                        (mp_str("denom"), mp_f64_bits(one_five)),
                        (mp_str("decay_duration"), mp_f64_bits(dur)),
                        (mp_str("last_sample_time"), mp_str(t1)),
                        (mp_str("n_samples"), mp_u64(8)),
                    ]),
                ),
            ]),
        ),
        (
            mp_u64(5),
            mp_map(&[
                (mp_str("spot"), mp_u64(50)),
                (mp_str("order_ntl"), mp_u64(800)),
                (mp_str("max_px"), mp_f64_bits(one_five)),
                (
                    mp_str("ema"),
                    mp_map(&[
                        (mp_str("num"), mp_f64_bits(neg_zero)),
                        (mp_str("denom"), mp_f64_bits(three_quarters)),
                        (mp_str("decay_duration"), mp_f64_bits(0u64)),
                        (mp_str("n_samples"), mp_u64(0)),
                    ]),
                ),
            ]),
        ),
    ]);
    let f40 = mp_map(&[(
        mp_str("user_to_staking_link2"),
        mp_map(&[
            (
                mp_addr(&a1),
                mp_map(&[(
                    mp_str("TradingUser"),
                    mp_map(&[(mp_str("staking_user"), mp_addr(&s1))]),
                )]),
            ),
            (
                mp_addr(&a2),
                mp_map(&[(
                    mp_str("StakingUser"),
                    mp_map(&[(mp_str("trading_user"), mp_addr(&s2))]),
                )]),
            ),
        ]),
    )]);
    let f49 = mp_map(&[
        (mp_addr(&a1), mp_u64(55)),
        (mp_addr(&a2), mp_u64(66)),
    ]);
    let px_item = |u: &str, px: u64, dpx: u64| {
        mp_map(&[
            (mp_str("u"), mp_str(u)),
            (mp_str("p"), mp_u64(px)),
            (mp_str("d"), mp_u64(dpx)),
        ])
    };
    let f52 = mp_array(&[
        mp_array(&[mp_str(t2), mp_map(&[(mp_str("pxs2"), mp_array(&[]))])]),
        mp_array(&[
            mp_str(t1),
            mp_map(&[(
                mp_str("pxs2"),
                mp_array(&[mp_array(&[
                    px_item(t_epoch, 11, 12),
                    px_item(t1, 21, 22),
                    px_item(t2, 31, 32),
                ])]),
            )]),
        ]),
    ]);
    let ust_rmp = mp_array(&[
        mp_array(&[
            mp_addr(&a2),
            mp_map(&[
                (mp_str("ln"), mp_u64(11)),
                (mp_str("R"), mp_u64(22)),
                (mp_str("C"), mp_i64(-33)),
                (mp_str("P"), mp_i64(-44)),
                (mp_str("t"), mp_str(t1)),
                (mp_str("no"), mp_u64(55)),
                (mp_str("f"), mp_bool(true)),
                (mp_str("r"), mp_u64(66)),
                (mp_str("a"), mp_str("portfolioMargin")),
                (mp_str("s"), mp_str("v")),
            ]),
        ]),
        mp_array(&[
            mp_addr(&a1),
            mp_map(&[
                (mp_str("ln"), mp_u64(1)),
                (mp_str("R"), mp_u64(2)),
                (mp_str("C"), mp_i64(3)),
                (mp_str("P"), mp_i64(4)),
                (mp_str("t"), mp_str(t2)),
                (mp_str("no"), mp_u64(5)),
                (mp_str("f"), mp_bool(false)),
                (mp_str("r"), mp_u64(6)),
                (mp_str("a"), mp_str("z")),
                (mp_str("s"), mp_nil()),
            ]),
        ]),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    state.exchange.fields[19] = Some(&f19);
    state.exchange.fields[21] = Some(&f21);
    state.exchange.fields[22] = Some(&f22);
    state.exchange.fields[34] = Some(&f34);
    state.exchange.fields[35] = Some(&f35);
    state.exchange.fields[36] = Some(&f36);
    state.exchange.fields[40] = Some(&f40);
    state.exchange.fields[49] = Some(&f49);
    state.exchange.fields[52] = Some(&f52);
    state.locus.fields[4] = Some(&ust_rmp);

    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();
    assert_eq!(named_report.source(), RootInputSource::NamedStateFile);
    assert_eq!(named_report.height(), HEIGHT);
    // 41/59 Exchange slots present => 18 missing; 7/16 Locus children => 9 missing.
    assert_eq!(named_report.missing_slots().count(), 18);
    assert_eq!(named_report.missing_locus_children().count(), 9);
    assert!(matches!(
        named_report.compute_state_root(),
        Err(Node115RootError::MissingSlots(m)) if m.len() == 18
    ));

    // --- 2. Materialize the EXACT SAME 10 slots in a #115 compact 0x42c8 Exchange image ---
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);
    let mut allocs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

    // Slot 19 @ 0x3f88 (stride 48, value at +24: cap, ptr, len)
    let mut r19 = vec![0u8; 2 * 48];
    r19[0..20].copy_from_slice(&a1);
    // empty string: len=0, ptr=0
    r19[48..68].copy_from_slice(&a2);
    write_word(&mut r19, 48 + 24 + 8, 1901);
    write_word(&mut r19, 48 + 24 + 16, 7);
    allocs.insert(1900, r19);
    allocs.insert(1901, b"alice-2".to_vec());
    write_ring_header(&mut image, 0x3f88, 2, 1900, 0, 2);

    // Slot 21 @ 0x3fa8 (stride 48, value at +24: n(+0), time(+8..+20))
    let mut r21 = vec![0u8; 2 * 48];
    r21[0..20].copy_from_slice(&a1);
    write_word(&mut r21, 24, 3);
    r21[48..68].copy_from_slice(&a2);
    write_word(&mut r21, 48 + 24, 12);
    write_time(&mut r21, 48 + 24 + 8, t1);
    allocs.insert(2100, r21);
    write_ring_header(&mut image, 0x3fa8, 2, 2100, 0, 2);

    // Slot 22 @ 0x3fc8 (ring stride 40 + guard at 0x3fe8)
    let mut pts22 = vec![0u8; 2 * 24];
    pts22[0..4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut pts22, 8, 77);
    write_word(&mut pts22, 16, 1000);
    pts22[24..28].copy_from_slice(&0u32.to_le_bytes());
    write_word(&mut pts22, 24 + 16, 2000);
    allocs.insert(2201, pts22);
    let mut r22 = vec![0u8; 2 * 40];
    // row 0: spot 4 -> None (cap = i64::MIN at value +0 = row +8)
    write_word(&mut r22, 0, 4);
    write_word(&mut r22, 8, i64::MIN as u64);
    // row 1: spot 9 -> Some(points vec id 2201 len 2, order_sz = 250)
    write_word(&mut r22, 40, 9);
    write_word(&mut r22, 40 + 8, 2); // cap
    write_word(&mut r22, 40 + 16, 2201); // ptr
    write_word(&mut r22, 40 + 24, 2); // len
    write_word(&mut r22, 40 + 32, 250); // order_sz
    allocs.insert(2200, r22);
    write_ring_header(&mut image, 0x3fc8, 2, 2200, 0, 2);
    write_word(&mut image, 0x3fe8, 3_000); // bucket_millis (+0)
    write_word(&mut image, 0x3ff0, 10_512_000); // last_bucket (+8)

    // Slot 34 @ 0x3ff8 (stride 56, value at +24: g(+0), t(+8), clock(+16..+28), b(+28))
    let mut r34 = vec![0u8; 2 * 56];
    r34[0..20].copy_from_slice(&a1);
    write_word(&mut r34, 24, 101);
    write_word(&mut r34, 24 + 8, 102);
    write_time(&mut r34, 24 + 16, t_epoch);
    r34[24 + 28] = 0;
    r34[56..76].copy_from_slice(&a2);
    write_word(&mut r34, 56 + 24, 201);
    write_word(&mut r34, 56 + 24 + 8, 202);
    write_time(&mut r34, 56 + 24 + 16, t2);
    r34[56 + 24 + 28] = 1;
    allocs.insert(3400, r34);
    write_ring_header(&mut image, 0x3ff8, 2, 3400, 0, 2);

    // Slot 35 @ 0x4018 (stride 56, value at +24: BTreeSet { root, height, count } + threshold(+24))
    allocs.insert(3501, make_btreeset_leaf(&[s1, s2]));
    let mut r35 = vec![0u8; 2 * 56];
    r35[0..20].copy_from_slice(&a1);
    // empty set + threshold 0
    r35[56..76].copy_from_slice(&a2);
    write_word(&mut r35, 56 + 24, 3501);
    write_word(&mut r35, 56 + 24 + 8, 0);
    write_word(&mut r35, 56 + 24 + 16, 2);
    write_word(&mut r35, 56 + 24 + 24, 2);
    allocs.insert(3500, r35);
    write_ring_header(&mut image, 0x4018, 2, 3500, 0, 2);

    // Slot 36 @ 0x4038 (stride 80, key +0, value +8: num, denom, dur, n_samples, time(+32), spot(+48), ntl(+56), max_px(+64))
    let mut r36 = vec![0u8; 2 * 80];
    // row 0: key 2
    write_word(&mut r36, 0, 2);
    write_word(&mut r36, 8, three_quarters);
    write_word(&mut r36, 16, one_five);
    write_word(&mut r36, 24, dur);
    write_word(&mut r36, 32, 8);
    write_time(&mut r36, 40, t1);
    write_word(&mut r36, 56, 20);
    write_word(&mut r36, 64, 400);
    write_word(&mut r36, 72, neg_zero);
    // row 1: key 5
    write_word(&mut r36, 80, 5);
    write_word(&mut r36, 88, neg_zero);
    write_word(&mut r36, 96, three_quarters);
    write_word(&mut r36, 104, 0);
    write_word(&mut r36, 112, 0);
    // last_sample_time = None (zeroes at +40..+52)
    write_word(&mut r36, 136, 50);
    write_word(&mut r36, 144, 800);
    write_word(&mut r36, 152, one_five);
    allocs.insert(3600, r36);
    write_ring_header(&mut image, 0x4038, 2, 3600, 0, 2);

    // Slot 40 @ 0x40a0 (stride 41, key +0..+20, value +20: tag(+0), addr(+1..+21))
    let mut r40 = vec![0u8; 2 * 41];
    r40[0..20].copy_from_slice(&a1);
    r40[20] = 1; // TradingUser
    r40[21..41].copy_from_slice(&s1);
    r40[41..61].copy_from_slice(&a2);
    r40[61] = 2; // StakingUser
    r40[62..82].copy_from_slice(&s2);
    allocs.insert(4000, r40);
    write_ring_header(&mut image, 0x40a0, 2, 4000, 0, 2);

    // Slot 49 @ 0x4138 (stride 32, key +0..+20, value +24: wei)
    let mut r49 = vec![0u8; 2 * 32];
    r49[0..20].copy_from_slice(&a1);
    write_word(&mut r49, 24, 55);
    r49[32..52].copy_from_slice(&a2);
    write_word(&mut r49, 32 + 24, 66);
    allocs.insert(4900, r49);
    write_ring_header(&mut image, 0x4138, 2, 4900, 0, 2);

    // Slot 52 @ 0x3d78 (stride 40: outer_time(+0..+12), Vec at +16..+40 of 96B triples)
    let mut triple52 = vec![0u8; 96];
    for (i, (u, px, dpx)) in [(t_epoch, 11, 12), (t1, 21, 22), (t2, 31, 32)]
        .into_iter()
        .enumerate()
    {
        let at = i * 32;
        write_word(&mut triple52, at, px);
        write_word(&mut triple52, at + 8, dpx);
        write_time(&mut triple52, at + 16, u);
    }
    allocs.insert(5201, triple52);
    let mut r52 = vec![0u8; 2 * 40];
    write_time(&mut r52, 0, t2);
    // row 0: empty pxs2 (len = 0)
    write_time(&mut r52, 40, t1);
    write_word(&mut r52, 40 + 16, 1); // cap
    write_word(&mut r52, 40 + 24, 5201); // ptr
    write_word(&mut r52, 40 + 32, 1); // len
    allocs.insert(5200, r52);
    write_ring_header(&mut image, 0x3d78, 2, 5200, 0, 2);

    // Locus child 4 `ust` @ 0x968 (rows_id +0x8, len +0x10, count +0x30; row 0x60B: value +0x8, key +0x48)
    let mut rust_rows = vec![0u8; 2 * 0x60];
    // row 0: a2
    let v0 = 0x8;
    write_word(&mut rust_rows, v0, 11);
    write_word(&mut rust_rows, v0 + 8, 22);
    write_word(&mut rust_rows, v0 + 0x10, (-33i64) as u64);
    write_word(&mut rust_rows, v0 + 0x18, (-44i64) as u64);
    write_word(&mut rust_rows, v0 + 0x20, 55);
    write_word(&mut rust_rows, v0 + 0x28, 66);
    write_time(&mut rust_rows, v0 + 0x30, t1);
    rust_rows[v0 + 0x3c] = 4; // PortfolioMargin
    rust_rows[v0 + 0x3d] = 1; // Some(Side::V)
    rust_rows[v0 + 0x3e] = 1; // flag true
    rust_rows[0x48..0x5c].copy_from_slice(&a2);
    // row 1: a1
    let v1 = 0x60 + 0x8;
    write_word(&mut rust_rows, v1, 1);
    write_word(&mut rust_rows, v1 + 8, 2);
    write_word(&mut rust_rows, v1 + 0x10, 3);
    write_word(&mut rust_rows, v1 + 0x18, 4);
    write_word(&mut rust_rows, v1 + 0x20, 5);
    write_word(&mut rust_rows, v1 + 0x28, 6);
    write_time(&mut rust_rows, v1 + 0x30, t2);
    rust_rows[v1 + 0x3c] = 2; // Z
    rust_rows[v1 + 0x3d] = 2; // None
    rust_rows[v1 + 0x3e] = 0; // flag false
    rust_rows[0x60 + 0x48..0x60 + 0x5c].copy_from_slice(&a1);
    allocs.insert(4040, rust_rows);
    write_word(&mut image, 0x968 + 0x8, 4040);
    write_word(&mut image, 0x968 + 0x10, 2);
    write_word(&mut image, 0x968 + 0x30, 2);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    // --- 3. Assert 100% EXACT ReductionNode & canonical byte equality across ALL 10 slots! ---
    for slot in EXTENDED_SLOTS {
        let named_slot = named_report.slots().nth(slot).unwrap();
        let compact_slot = compact_report.slots().nth(slot).unwrap();
        assert_eq!(
            named_slot.capture, compact_slot.capture,
            "slot {slot} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_slot.field
        );
        let Some(CaptureSlot::Value(named_node)) = named_slot.capture else {
            panic!("slot {slot} unexpectedly absent");
        };
        let Some(CaptureSlot::Value(compact_node)) = compact_slot.capture else {
            panic!("compact slot {slot} unexpectedly absent");
        };
        assert_eq!(
            encode_reduction_node(named_node).unwrap(),
            encode_reduction_node(compact_node).unwrap(),
            "encoded bytes mismatch on slot {slot}"
        );
    }

    let named_ust = named_report.locus_children().nth(4).unwrap().capture.unwrap();
    let compact_ust = compact_report
        .locus_children()
        .nth(4)
        .unwrap()
        .capture
        .unwrap();
    assert_eq!(named_ust, compact_ust, "Locus child 4 (ust) mismatch");
    assert_eq!(
        encode_reduction_node(named_ust).unwrap(),
        encode_reduction_node(compact_ust).unwrap()
    );
}
