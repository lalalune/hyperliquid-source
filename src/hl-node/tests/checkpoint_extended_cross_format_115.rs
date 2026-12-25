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
const EXTENDED_SLOTS: [usize; 18] = [
    3, 6, 9, 18, 19, 21, 22, 34, 35, 36, 40, 48, 49, 52, 53, 56, 57, 58,
];
const EXTENDED_LOCUS: [usize; 8] = [3, 4, 7, 8, 10, 11, 12, 15];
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
    if items.len() < 16 {
        out.push(0x90 | (items.len() as u8));
    } else {
        out.push(0xdc);
        out.extend_from_slice(&(items.len() as u16).to_be_bytes());
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn mp_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    if entries.len() < 16 {
        out.push(0x80 | (entries.len() as u8));
    } else {
        out.push(0xde);
        out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    }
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

fn make_uar_btreeset_leaf(entries: &[(u64, u64)]) -> Vec<u8> {
    assert!((1..=11).contains(&entries.len()));
    let mut node = vec![0u8; 0xc0];
    for (i, &(tag, payload)) in entries.iter().enumerate() {
        write_word(&mut node, i * 16, tag);
        write_word(&mut node, i * 16 + 8, payload);
    }
    node[0xba..0xbc].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    node
}

fn write_ac_compact(buf: &mut [u8], base: usize, p: u64, m: u64, l: u64, l_upper: u64, m_grp: [u64; 5], b_grp: [u64; 5], c_grp: [u64; 5], s_n: u64, s_t: &str, t_n: u64, t_t: &str) {
    write_word(buf, base, s_n);
    write_time(buf, base + 8, s_t);
    write_word(buf, base + 0x18, t_n);
    write_time(buf, base + 0x18 + 8, t_t);
    write_word(buf, base + 0x30, p);
    write_word(buf, base + 0x38, m);
    write_word(buf, base + 0x40, l);
    write_word(buf, base + 0x48, l_upper);
    for (g_off, grp) in [(0x50, m_grp), (0x78, b_grp), (0xa0, c_grp)] {
        for (i, v) in grp.into_iter().enumerate() {
            write_word(buf, base + g_off + i * 8, v);
        }
    }
}

fn make_set32_leaf(entries: &[[u8; 32]]) -> Vec<u8> {
    assert!((1..=11).contains(&entries.len()));
    let mut node = vec![0u8; 0x170];
    for (i, k) in entries.iter().enumerate() {
        node[32 * i..32 * (i + 1)].copy_from_slice(k);
    }
    // parent=0 at 0x160, edge=0 at 0x168, len at 0x16a
    node[0x16a..0x16c].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    node
}

fn mp_hex32(b: &[u8; 32]) -> Vec<u8> {
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    mp_str(&format!("0x{hex}"))
}

fn write_dense_table(image: &mut [u8], offset: usize, cap: u64, ptr: u64, len: u64) {
    write_word(image, offset, cap);
    write_word(image, offset + 8, ptr);
    write_word(image, offset + 16, len);
    write_word(image, offset + 48, len);
}

#[test]
fn populated_named_state_file_matches_compact_exchange_visitors_across_all_twentysix_slots() {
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

    let f48 = mp_map(&[(
        mp_str("risk_free_rate"),
        mp_map(&[
            (
                mp_str("v"),
                mp_map(&[
                    (
                        mp_addr(&a1),
                        mp_map(&[(mp_str("t"), mp_str(t1)), (mp_str("v"), mp_f64_bits(one_five))]),
                    ),
                    (
                        mp_addr(&a2),
                        mp_map(&[(mp_str("t"), mp_str(t2)), (mp_str("v"), mp_f64_bits(neg_zero))]),
                    ),
                ]),
            ),
            (mp_str("m"), mp_f64_bits(three_quarters)),
            (
                mp_str("b"),
                mp_map(&[
                    (mp_str("last_bucket"), mp_u64(42)),
                    (mp_str("bucket_millis"), mp_u64(60_000)),
                ]),
            ),
        ]),
    )]);
    let uar_rmp = mp_map(&[
        (mp_addr(&a1), mp_array(&[])),
        (
            mp_addr(&a2),
            mp_array(&[
                mp_map(&[(mp_str("Perp"), mp_u64(7))]),
                mp_map(&[(mp_str("Token"), mp_u64(99))]),
                mp_str("ActivateUnifiedAccount"),
                mp_str("AllBoleTokens"),
            ]),
        ),
    ]);
    let mp_liq = |t: u64, s: u64, c: u64, u: u64, l: u64| {
        mp_map(&[
            (mp_str("t"), mp_u64(t)),
            (mp_str("s"), mp_u64(s)),
            (mp_str("c"), mp_u64(c)),
            (mp_str("u"), mp_u64(u)),
            (mp_str("l"), mp_u64(l)),
        ])
    };
    let mp_bc = |n: u64, t: &str| mp_map(&[(mp_str("n"), mp_u64(n)), (mp_str("t"), mp_str(t))]);
    let ac1_rmp = mp_map(&[
        (mp_str("p"), mp_u64(1)),
        (mp_str("m"), mp_u64(2)),
        (mp_str("l"), mp_u64(3)),
        (mp_str("L"), mp_u64(4)),
        (mp_str("M"), mp_liq(10, 11, 12, 13, 14)),
        (mp_str("b"), mp_liq(20, 21, 22, 23, 24)),
        (mp_str("c"), mp_liq(30, 31, 32, 33, 34)),
        (mp_str("s"), mp_bc(77, t1)),
        (mp_str("t"), mp_bc(88, t2)),
    ]);
    let ctr_rmp = mp_map(&[
        (mp_str("tn"), mp_u64(100)),
        (mp_str("vn"), mp_u64(101)),
        (mp_str("tc"), mp_u64(102)),
        (mp_str("sc"), mp_u64(103)),
        (mp_str("to"), mp_u64(104)),
        (mp_str("so"), mp_u64(105)),
        (mp_str("ac"), ac1_rmp.clone()),
        (mp_str("ad"), mp_u64(106)),
    ]);
    let uac_rmp = mp_array(&[
        mp_array(&[mp_addr(&a2), ac1_rmp]),
        mp_array(&[mp_addr(&a1), mp_map(&[])]),
    ]);
    let vlt_rmp = mp_map(&[
        (
            mp_addr(&a1),
            mp_map(&[
                (mp_str("name"), mp_str("alpha")),
                (mp_str("description"), mp_str("")),
                (mp_str("create_time"), mp_str(t1)),
                (mp_str("vault_user"), mp_addr(&a1)),
                (mp_str("leader"), mp_addr(&s1)),
                (
                    mp_str("user_states"),
                    mp_map(&[(
                        mp_addr(&s2),
                        mp_map(&[
                            (
                                mp_str("o"),
                                mp_map(&[
                                    (mp_str("f"), mp_f64_bits(three_quarters)),
                                    (mp_str("b"), mp_u64(500)),
                                ]),
                            ),
                            (mp_str("n"), mp_i64(-25)),
                            (mp_str("v"), mp_str(t1)),
                            (mp_str("l"), mp_str(t2)),
                        ]),
                    )]),
                ),
                (mp_str("leader_commission"), mp_f64_bits(0.1f64.to_bits())),
                (mp_str("is_closed"), mp_bool(false)),
                (mp_str("lockup_duration"), mp_f64_bits(dur)),
                (mp_str("allow_deposits"), mp_bool(true)),
                (
                    mp_str("relationship"),
                    mp_map(&[
                        (mp_str("type"), mp_str("parent")),
                        (
                            mp_str("data"),
                            mp_map(&[(
                                mp_str("childAddresses"),
                                mp_array(&[mp_addr(&s2), mp_addr(&s1)]),
                            )]),
                        ),
                    ]),
                ),
                (mp_str("always_close_on_withdraw"), mp_bool(true)),
                (mp_str("s"), mp_str("U")),
            ]),
        ),
        (
            mp_addr(&a2),
            mp_map(&[
                (mp_str("name"), mp_str("beta")),
                (mp_str("description"), mp_str("child vault")),
                (mp_str("create_time"), mp_str(t2)),
                (mp_str("vault_user"), mp_addr(&a2)),
                (mp_str("leader"), mp_addr(&s2)),
                (mp_str("user_states"), mp_map(&[])),
                (mp_str("leader_commission"), mp_f64_bits(neg_zero)),
                (mp_str("is_closed"), mp_bool(true)),
                (mp_str("lockup_duration"), mp_f64_bits(0u64)),
                (mp_str("allow_deposits"), mp_bool(false)),
                (
                    mp_str("relationship"),
                    mp_map(&[(mp_str("type"), mp_str("child"))]),
                ),
                (mp_str("always_close_on_withdraw"), mp_bool(false)),
                (mp_str("s"), mp_str("D")),
            ]),
        ),
    ]);
    let msc_rmp = mp_map(&[
        (mp_str("apw"), mp_f64_bits(one_five)),
        (mp_str("ape"), mp_bool(true)),
        (mp_str("tse"), mp_bool(false)),
        (mp_str("mts"), mp_u64(300)),
        (mp_str("nts"), mp_u64(400)),
        (
            mp_str("uts"),
            mp_map(&[(mp_addr(&a1), mp_u64(11)), (mp_addr(&a2), mp_u64(22))]),
        ),
        (mp_str("scri"), mp_bool(true)),
    ]);

    let f3 = mp_map(&[
        (
            mp_str("user_to_main_agent"),
            mp_array(&[
                mp_array(&[
                    mp_addr(&a2),
                    mp_map(&[(mp_str("v"), mp_str(t1)), (mp_str("a"), mp_addr(&s1))]),
                ]),
                mp_array(&[mp_addr(&a1), mp_map(&[(mp_str("a"), mp_addr(&s2))])]),
            ]),
        ),
        (
            mp_str("user_to_extra_agents"),
            mp_array(&[mp_array(&[
                mp_addr(&a1),
                mp_array(&[
                    mp_map(&[
                        (mp_str("n"), mp_str("bot1")),
                        (mp_str("v"), mp_str(t2)),
                        (mp_str("a"), mp_addr(&s1)),
                    ]),
                    mp_map(&[(mp_str("a"), mp_addr(&s2))]),
                ]),
            ])]),
        ),
        (
            mp_str("agent_to_user"),
            mp_array(&[mp_array(&[mp_addr(&s1), mp_addr(&a1)])]),
        ),
        (
            mp_str("address_to_nonce_set"),
            mp_array(&[mp_array(&[
                mp_addr(&a1),
                mp_array(&[mp_u64(50), mp_u64(10)]),
            ])]),
        ),
        (
            mp_str("user_to_pending_agent_removals"),
            mp_array(&[mp_array(&[
                mp_addr(&a2),
                mp_array(&[mp_array(&[mp_addr(&s1), mp_str(t1)])]),
            ])]),
        ),
    ]);
    let f6 = mp_map(&[
        (
            mp_str("user_to_sub_accounts"),
            mp_array(&[
                mp_array(&[
                    mp_addr(&a2),
                    mp_array(&[mp_map(&[
                        (mp_str("n"), mp_str("sub-a")),
                        (mp_str("s"), mp_addr(&s1)),
                        (mp_str("m"), mp_addr(&a2)),
                    ])]),
                ]),
                mp_array(&[mp_addr(&a1), mp_array(&[])]),
            ]),
        ),
        (
            mp_str("sub_account_to_master"),
            mp_array(&[mp_array(&[mp_addr(&s1), mp_addr(&a2)])]),
        ),
    ]);
    let f18 = mp_map(&[
        (
            mp_str("running_heap"),
            mp_array(&[mp_map(&[
                (mp_str("next_slice_time"), mp_str(t1)),
                (mp_str("user"), mp_addr(&a1)),
                (mp_str("twap_id"), mp_u64(7)),
            ])]),
        ),
        (
            mp_str("user_to_id_to_state"),
            mp_map(&[(
                mp_addr(&a1),
                mp_map(&[(
                    mp_u64(7),
                    mp_map(&[
                        (mp_str("u"), mp_addr(&a1)),
                        (
                            mp_str("s"),
                            mp_map(&[
                                (mp_str("r"), mp_bool(true)),
                                (mp_str("a"), mp_u64(3)),
                                (mp_str("s"), mp_str("A")),
                                (mp_str("z"), mp_u64(100)),
                                (mp_str("d"), mp_f64_bits(dur)),
                                (mp_str("sp"), mp_u64(500)),
                            ]),
                        ),
                        (mp_str("t"), mp_u64(10)),
                        (mp_str("n"), mp_str(t2)),
                        (mp_str("e"), mp_u64(25)),
                        (mp_str("E"), mp_u64(250)),
                        (mp_str("S"), mp_u64(2)),
                    ]),
                )]),
            )]),
        ),
        (
            mp_str("user_to_id_to_waiting"),
            mp_map(&[(
                mp_addr(&a2),
                mp_map(&[(
                    mp_u64(9),
                    mp_map(&[
                        (mp_str("u"), mp_addr(&a2)),
                        (
                            mp_str("t"),
                            mp_map(&[(mp_str("a"), mp_bool(true)), (mp_str("p"), mp_u64(777))]),
                        ),
                        (
                            mp_str("s"),
                            mp_map(&[
                                (mp_str("R"), mp_bool(true)),
                                (mp_str("a"), mp_u64(4)),
                                (mp_str("s"), mp_str("B")),
                                (mp_str("z"), mp_u64(50)),
                                (mp_str("d"), mp_f64_bits(0u64)),
                                (mp_str("sp"), mp_nil()),
                            ]),
                        ),
                        (mp_str("T"), mp_u64(15)),
                    ]),
                )]),
            )]),
        ),
    ]);
    let d1 = [0xabu8; 32];
    let d2 = [0xcdu8; 32];
    let sig_rmp = mp_map(&[
        (mp_str("r"), mp_str("0x1")),
        (mp_str("s"), mp_str("0x2")),
        (mp_str("v"), mp_u64(27)),
    ]);
    let mut sig_r_le = [0u8; 32];
    sig_r_le[0] = 1;
    let mut sig_s_le = [0u8; 32];
    sig_s_le[0] = 2;
    let mk_sig_tracker = |label: &str, flag: bool, digest: Option<[u8; 32]>| {
        mp_map(&[
            (
                mp_str("tracker"),
                mp_map(&[
                    (mp_str("name"), mp_str(label)),
                    (
                        mp_str("hsc"),
                        mp_map(&[
                            (mp_str("q"), mp_f64_bits(three_quarters)),
                            (mp_str("i"), mp_f64_bits(one_five)),
                        ]),
                    ),
                    (
                        mp_str("i"),
                        mp_map(&[(
                            mp_u64(100),
                            mp_map(&[
                                (mp_str("qst"), mp_map(&[(mp_str("Q"), mp_hex32(&d1))])),
                                (
                                    mp_str("vts"),
                                    mp_map(&[(
                                        mp_hex32(&d1),
                                        mp_map(&[
                                            (mp_str("vks"), mp_map(&[(mp_hex32(&d2), sig_rmp.clone())])),
                                            (mp_str("hvs"), mp_map(&[(mp_addr(&a1), sig_rmp.clone())])),
                                        ]),
                                    )]),
                                ),
                            ]),
                        )]),
                    ),
                ]),
            ),
            (
                mp_str("qrs"),
                mp_array(&[mp_array(&[
                    mp_u64(100),
                    mp_map(&[
                        (mp_str("h"), mp_hex32(&d1)),
                        (mp_str("a"), mp_map(&[(mp_addr(&a1), sig_rmp.clone())])),
                        (mp_str("b"), mp_map(&[])),
                    ]),
                ])]),
            ),
            (mp_str("highest_quorum_height"), mp_u64(100)),
            (
                mp_str("htm"),
                mp_map(&[(mp_u64(100), mp_map(&[(mp_str("t"), mp_str(t1))]))]),
            ),
            (mp_str("adu"), mp_f64_bits(dur)),
            (
                mp_str("h"),
                mp_map(&[
                    (mp_str("q"), mp_bool(flag)),
                    (
                        mp_str("l"),
                        digest.map_or_else(mp_nil, |d| mp_hex32(&d)),
                    ),
                ]),
            ),
        ])
    };
    let f56 = mk_sig_tracker("lhvt", true, Some(d2));
    let f57 = mk_sig_tracker("advt", false, None);
    let f58 = mp_map(&[
        (
            mp_str("uta"),
            mp_map(&[
                (mp_addr(&a1), mp_array(&[mp_u64(11), mp_str("technical")])),
                (mp_addr(&a2), mp_array(&[mp_u64(22), mp_str("treasury")])),
            ]),
        ),
        (
            mp_str("mou"),
            mp_map(&[
                (
                    mp_str("u"),
                    mp_array(&[
                        mp_array(&[mp_array(&[mp_u64(1), mp_u64(500)])]),
                        mp_array(&[]),
                        mp_array(&[mp_array(&[mp_u64(2), mp_u64(600)])]),
                    ]),
                ),
                (mp_str("l"), mp_str("ReferenceOracle")),
            ]),
        ),
        (mp_str("sgd"), mp_f64_bits(dur)),
        (
            mp_str("sog"),
            mp_map(&[
                (mp_str("last_bucket"), mp_u64(700)),
                (mp_str("bucket_millis"), mp_u64(4000)),
            ]),
        ),
        (mp_str("tde"), mp_bool(true)),
        (mp_str("tce"), mp_bool(false)),
        (mp_str("i"), mp_array(&[mp_u64(99), mp_bool(true)])),
        (mp_str("mtpt"), mp_u64(2000)),
        (mp_str("pmc"), mp_str(t1)),
        (mp_str("sre"), mp_array(&[mp_addr(&s2), mp_addr(&s1)])),
        (
            mp_str("vpv"),
            mp_map(&[
                (
                    mp_addr(&a1),
                    mp_map(&[(mp_str("version"), mp_nil()), (mp_str("time"), mp_str(t1))]),
                ),
                (
                    mp_addr(&a2),
                    mp_map(&[(mp_str("version"), mp_addr(&s1)), (mp_str("time"), mp_str(t2))]),
                ),
            ]),
        ),
        (mp_str("aci"), mp_u64(3000)),
    ]);

    let f9 = mp_map(&[
        (
            mp_str("epoch_states"),
            mp_map(&[(
                mp_u64(1),
                mp_map(&[
                    (
                        mp_str("validator_states"),
                        mp_map(&[(
                            mp_hex32(&d1),
                            mp_map(&[
                                (mp_str("delegations"), mp_map(&[(mp_addr(&a1), mp_u64(500))])),
                                (mp_str("hot_user"), mp_addr(&s1)),
                                (mp_str("cold_user"), mp_addr(&s2)),
                            ]),
                        )]),
                    ),
                    (mp_str("start_time"), mp_str(t1)),
                ]),
            )]),
        ),
        (mp_str("active_epoch"), mp_u64(1)),
        (
            mp_str("cur_epoch_state"),
            mp_map(&[
                (
                    mp_str("validator_states"),
                    mp_map(&[(
                        mp_hex32(&d2),
                        mp_map(&[
                            (mp_str("delegations"), mp_map(&[])),
                            (mp_str("hot_user"), mp_addr(&a1)),
                            (mp_str("cold_user"), mp_addr(&a2)),
                        ]),
                    )]),
                ),
                (mp_str("start_time"), mp_str(t2)),
            ]),
        ),
        (mp_str("cur_epoch"), mp_u64(2)),
        (mp_str("epoch_duration_seconds"), mp_u64(3600)),
        (mp_str("allowed_validators"), mp_array(&[mp_hex32(&d1), mp_hex32(&d2)])),
    ]);
    let f53 = mp_map(&[
        (
            mp_str("gpa"),
            mp_array(&[mp_map(&[
                (
                    mp_str("a"),
                    mp_map(&[
                        (
                            mp_str("bucket_guard"),
                            mp_map(&[
                                (mp_str("last_bucket"), mp_u64(10)),
                                (mp_str("bucket_millis"), mp_u64(1000)),
                            ]),
                        ),
                        (mp_str("start_gas_wei"), mp_u64(200)),
                        (mp_str("end_gas_wei"), mp_u64(300)),
                        (mp_str("token"), mp_u64(5)),
                        (mp_str("initial_gas_to_last_auction_gas_ratio"), mp_u64(2)),
                        (mp_str("min_gas"), mp_u64(50)),
                    ]),
                ),
                (
                    mp_str("cw"),
                    mp_map(&[(
                        mp_str("Ip"),
                        mp_array(&[mp_u64(10), mp_u64(0), mp_u64(0), mp_u64(1)]),
                    )]),
                ),
                (mp_str("pw"), mp_nil()),
            ])]),
        ),
        (mp_str("gpc"), mp_map(&[(mp_str("gm"), mp_u64(99))])),
        (
            mp_str("pgp"),
            mp_array(&[mp_array(&[
                mp_addr(&a2),
                mp_map(&[
                    (mp_str("w"), mp_u64(11)),
                    (mp_str("u"), mp_u64(22)),
                    (mp_str("C"), mp_i64(-33)),
                    (mp_str("P"), mp_i64(44)),
                ]),
            ])]),
        ),
        (
            mp_str("prp"),
            mp_map(&[
                (mp_str("d"), mp_f64_bits(dur)),
                (mp_str("D"), mp_f64_bits(one_five)),
                (mp_str("r"), mp_f64_bits(three_quarters)),
                (mp_str("b"), mp_f64_bits(dur)),
                (mp_str("a"), mp_bool(true)),
                (mp_str("A"), mp_nil()),
            ]),
        ),
        (mp_str("mdb"), mp_u64(555)),
    ]);

    let ftr_rmp = mp_map(&[
        (
            mp_str("fee_schedule"),
            mp_map(&[
                (
                    mp_str("rates"),
                    mp_array(&[
                        mp_f64_bits(neg_zero),
                        mp_f64_bits(three_quarters),
                        mp_f64_bits(one_five),
                        mp_f64_bits(dur),
                    ]),
                ),
                (
                    mp_str("tiers"),
                    mp_map(&[
                        (
                            mp_str("vip"),
                            mp_array(&[mp_map(&[
                                (mp_str("ntl_cutoff"), mp_u64(1000)),
                                (
                                    mp_str("rates"),
                                    mp_array(&[
                                        mp_f64_bits(three_quarters),
                                        mp_f64_bits(one_five),
                                        mp_f64_bits(0u64),
                                        mp_f64_bits(dur),
                                    ]),
                                ),
                                (mp_str("staking_keep_frac_for_referrer"), mp_f64_bits(three_quarters)),
                            ])]),
                        ),
                        (
                            mp_str("mm"),
                            mp_array(&[mp_map(&[
                                (mp_str("maker_fraction_cutoff"), mp_f64_bits(three_quarters)),
                                (mp_str("add"), mp_f64_bits(neg_zero)),
                            ])]),
                        ),
                    ]),
                ),
                (mp_str("referral_discount"), mp_f64_bits(three_quarters)),
                (mp_str("referrer_keep"), mp_f64_bits(one_five)),
                (mp_str("destination"), mp_addr(&s1)),
                (
                    mp_str("extra_destination_fractions"),
                    mp_map(&[(mp_addr(&a1), mp_f64_bits(three_quarters))]),
                ),
                (
                    mp_str("stake_discount_tiers"),
                    mp_map(&[(
                        mp_str("tiers"),
                        mp_array(&[mp_map(&[
                            (mp_str("boms"), mp_f64_bits(one_five)),
                            (mp_str("discount"), mp_f64_bits(three_quarters)),
                        ])]),
                    )]),
                ),
                (mp_str("weigh_spot_volume_double"), mp_bool(true)),
            ]),
        ),
        (mp_str("unrewarded_users"), mp_array(&[mp_addr(&s1), mp_addr(&s2)])),
        (
            mp_str("user_states"),
            mp_array(&[mp_array(&[
                mp_addr(&a2),
                mp_map(&[
                    (mp_str("r"), mp_addr(&s1)),
                    (
                        mp_str("F"),
                        mp_map(&[
                            (
                                mp_str("r"),
                                mp_array(&[
                                    mp_f64_bits(three_quarters),
                                    mp_f64_bits(one_five),
                                    mp_f64_bits(0u64),
                                    mp_f64_bits(dur),
                                ]),
                            ),
                            (mp_str("b"), mp_f64_bits(one_five)),
                            (
                                mp_str("t"),
                                mp_map(&[
                                    (
                                        mp_str("b"),
                                        mp_array(&[
                                            mp_f64_bits(one_five),
                                            mp_f64_bits(0u64),
                                            mp_f64_bits(0u64),
                                            mp_f64_bits(0u64),
                                        ]),
                                    ),
                                    (mp_str("e"), mp_str("2024-07-15")),
                                ]),
                            ),
                            (mp_str("s"), mp_f64_bits(three_quarters)),
                        ]),
                    ),
                    (mp_str("m"), mp_map(&[(mp_addr(&a1), mp_u64(42))])),
                    (mp_str("l"), mp_str("2024-07-16")),
                    (
                        mp_str("T"),
                        mp_map(&[(
                            mp_u64(1),
                            mp_map(&[
                                (mp_str("V"), mp_u64(10)),
                                (mp_str("U"), mp_u64(20)),
                                (mp_str("C"), mp_u64(30)),
                                (mp_str("r"), mp_u64(40)),
                                (mp_str("F"), mp_u64(50)),
                                (mp_str("T"), mp_u64(60)),
                            ]),
                        )]),
                    ),
                ]),
            ])]),
        ),
        (
            mp_str("referrer_states"),
            mp_map(&[(
                mp_addr(&s1),
                mp_map(&[
                    (mp_str("c"), mp_str("REF1")),
                    (mp_str("n"), mp_u64(5)),
                    (
                        mp_str("s"),
                        mp_map(&[(mp_addr(&a1), mp_map(&[(mp_str("t"), mp_str(t1))]))]),
                    ),
                    (mp_str("b"), mp_u64(7)),
                    (mp_str("n_per_bucket"), mp_u64(9)),
                ]),
            )]),
        ),
        (mp_str("code_to_referrer"), mp_map(&[(mp_str("REF1"), mp_addr(&s1))])),
        (mp_str("referral_bucket_millis"), mp_u64(1234)),
        (mp_str("total_fees_collected"), mp_i64(-777)),
        (mp_str("total_spot_fees_collected"), mp_u64(888)),
        (
            mp_str("collected_builder_fees"),
            mp_map(&[(mp_addr(&a1), mp_map(&[(mp_u64(2), mp_u64(333))]))]),
        ),
        (mp_str("trials_disabled"), mp_bool(true)),
    ]);

    let blp_rmp = mp_map(&[
        (mp_str("dp"), mp_bool(true)),
        (mp_str("du"), mp_bool(false)),
        (mp_str("o"), mp_bool(true)),
        (mp_str("os"), mp_bool(false)),
        (mp_str("pmmt"), mp_u64(10)),
        (mp_str("pmmu"), mp_u64(20)),
        (mp_str("e"), mp_bool(true)),
        (mp_str("pmv"), mp_u64(30)),
        (mp_str("pma"), mp_i64(-99)),
        (
            mp_str("r"),
            mp_map(&[
                (mp_str("u"), mp_bool(true)),
                (mp_str("p"), mp_u64(4)),
                (
                    mp_str("t"),
                    mp_map(&[(
                        mp_u64(2),
                        mp_map(&[
                            (mp_str("T"), mp_str(t1)),
                            (mp_str("t"), mp_u64(11)),
                            (mp_str("P"), mp_u64(12)),
                            (mp_str("pc"), mp_u64(13)),
                            (mp_str("M"), mp_u64(14)),
                            (
                                mp_str("l"),
                                mp_array(&[
                                    mp_map(&[(mp_str("t"), mp_u64(1)), (mp_str("m"), mp_u64(2)), (mp_str("u"), mp_u64(3)), (mp_str("i"), mp_u64(4))]),
                                    mp_map(&[(mp_str("t"), mp_u64(5)), (mp_str("m"), mp_u64(6)), (mp_str("u"), mp_u64(7)), (mp_str("i"), mp_u64(8))]),
                                ]),
                            ),
                            (
                                mp_str("y"),
                                mp_map(&[(mp_str("i"), mp_u64(21)), (mp_str("a"), mp_u64(22)), (mp_str("k"), mp_u64(23)), (mp_str("u"), mp_u64(24))]),
                            ),
                            (mp_str("o"), mp_u64(500)),
                            (mp_str("v"), mp_u64(77)),
                        ]),
                    )]),
                ),
            ]),
        ),
        (mp_str("p"), mp_f64_bits(three_quarters)),
        (mp_str("n"), mp_f64_bits(one_five)),
        (
            mp_str("b"),
            mp_map(&[
                (mp_str("e"), mp_f64_bits(dur)),
                (
                    mp_str("er"),
                    mp_array(&[mp_array(&[
                        mp_u64(9),
                        mp_map(&[
                            (mp_str("p"), mp_u64(101)),
                            (mp_str("c"), mp_u64(202)),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (
            mp_str("bog"),
            mp_map(&[(mp_str("last_bucket"), mp_u64(1)), (mp_str("bucket_millis"), mp_u64(1000))]),
        ),
        (mp_str("pmdl"), mp_map(&[(mp_str("n"), mp_u64(2)), (mp_str("m"), mp_u64(2000))])),
        (mp_str("pml"), mp_map(&[(mp_str("n"), mp_u64(3)), (mp_str("m"), mp_u64(3000))])),
        (mp_str("uobc"), mp_map(&[(mp_str("n"), mp_u64(4)), (mp_str("t"), mp_str(t2))])),
        (mp_str("ubgl"), mp_map(&[(mp_str("n"), mp_u64(5)), (mp_str("m"), mp_u64(5000))])),
        (mp_str("ubul"), mp_map(&[(mp_str("n"), mp_u64(6)), (mp_str("m"), mp_u64(6000))])),
        (mp_str("bwo"), mp_bool(true)),
        (mp_str("mbs"), mp_u64(700)),
        (
            mp_str("u"),
            mp_map(&[(
                mp_addr(&a1),
                mp_map(&[
                    (mp_str("o"), mp_map(&[(mp_str("n"), mp_u64(3)), (mp_str("t"), mp_str(t1))])),
                    (
                        mp_str("t"),
                        mp_map(&[(
                            mp_u64(2),
                            mp_array(&[
                                mp_map(&[(mp_str("b"), mp_u64(31)), (mp_str("s"), mp_u64(32))]),
                                mp_map(&[(mp_str("b"), mp_u64(33)), (mp_str("s"), mp_u64(34))]),
                            ]),
                        )]),
                    ),
                ]),
            )]),
        ),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    state.exchange.fields[1] = None;
    state.exchange.fields[2] = None;
    state.exchange.fields[3] = Some(&f3);
    state.exchange.fields[6] = Some(&f6);
    state.exchange.fields[8] = None;
    state.exchange.fields[9] = Some(&f9);
    state.exchange.fields[10] = None;
    state.exchange.fields[18] = Some(&f18);
    state.exchange.fields[19] = Some(&f19);
    state.exchange.fields[21] = Some(&f21);
    state.exchange.fields[22] = Some(&f22);
    state.exchange.fields[32] = None;
    state.exchange.fields[34] = Some(&f34);
    state.exchange.fields[35] = Some(&f35);
    state.exchange.fields[36] = Some(&f36);
    state.exchange.fields[39] = None;
    state.exchange.fields[40] = Some(&f40);
    state.exchange.fields[41] = None;
    state.exchange.fields[48] = Some(&f48);
    state.exchange.fields[49] = Some(&f49);
    state.exchange.fields[52] = Some(&f52);
    state.exchange.fields[53] = Some(&f53);
    state.exchange.fields[56] = Some(&f56);
    state.exchange.fields[57] = Some(&f57);
    state.exchange.fields[58] = Some(&f58);
    state.locus.fields[1] = None;
    state.locus.fields[2] = None;
    state.locus.fields[3] = Some(&ftr_rmp);
    state.locus.fields[4] = Some(&ust_rmp);
    state.locus.fields[7] = Some(&uar_rmp);
    state.locus.fields[8] = Some(&blp_rmp);
    state.locus.fields[10] = Some(&ctr_rmp);
    state.locus.fields[11] = Some(&uac_rmp);
    state.locus.fields[12] = Some(&vlt_rmp);
    state.locus.fields[15] = Some(&msc_rmp);

    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();
    assert_eq!(named_report.source(), RootInputSource::NamedStateFile);
    assert_eq!(named_report.height(), HEIGHT);
    // 50/59 Exchange slots present => 9 missing; 14/16 Locus children => 2 missing (cls, scl).
    assert_eq!(named_report.missing_slots().count(), 9);
    assert_eq!(named_report.missing_locus_children().count(), 2);
    assert!(matches!(
        named_report.compute_state_root(),
        Err(Node115RootError::MissingSlots(m)) if m.len() == 9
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

    // Slot 48 @ 0x37f0..0x3830 (opt tag +0, median +8, ring +16 stride 48, guard +48)
    image[0x37f0..0x37f4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, 0x37f8, three_quarters);
    let mut r48 = vec![0u8; 2 * 48];
    r48[0..20].copy_from_slice(&a1);
    write_word(&mut r48, 24, one_five);
    write_time(&mut r48, 24 + 8, t1);
    r48[48..68].copy_from_slice(&a2);
    write_word(&mut r48, 48 + 24, neg_zero);
    write_time(&mut r48, 48 + 24 + 8, t2);
    allocs.insert(4800, r48);
    write_ring_header(&mut image, 0x3800, 2, 4800, 0, 2);
    write_word(&mut image, 0x3820, 60_000);
    write_word(&mut image, 0x3828, 42);

    // Locus child 7 `uaR` @ 0x9f8 (ring stride 48, value at +24: BTreeSet header)
    allocs.insert(7001, make_uar_btreeset_leaf(&[(0, 7), (2, 99), (5, 0), (6, 0)]));
    let mut r_uar = vec![0u8; 2 * 48];
    r_uar[0..20].copy_from_slice(&a1);
    // empty set
    r_uar[48..68].copy_from_slice(&a2);
    write_word(&mut r_uar, 48 + 24, 7001);
    write_word(&mut r_uar, 48 + 24 + 8, 0);
    write_word(&mut r_uar, 48 + 24 + 16, 4);
    allocs.insert(7000, r_uar);
    write_ring_header(&mut image, 0x9f8, 2, 7000, 0, 2);

    // Locus child 10 `ctr` @ 0xa78..0xb78
    write_ac_compact(
        &mut image, 0xa78, 1, 2, 3, 4,
        [10, 11, 12, 13, 14], [20, 21, 22, 23, 24], [30, 31, 32, 33, 34],
        77, t1, 88, t2,
    );
    for (off, val) in [(0xc8, 100), (0xd0, 101), (0xd8, 102), (0xe0, 103), (0xe8, 104), (0xf0, 105), (0xf8, 106)] {
        write_word(&mut image, 0xa78 + off, val);
    }

    // Locus child 11 `uac` @ 0x9b0 (dense rows stride 0xe8: ac +0..+0xc8, key +0xd0..+0xe4)
    let mut r_uac = vec![0u8; 2 * 0xe8];
    write_ac_compact(
        &mut r_uac, 0, 1, 2, 3, 4,
        [10, 11, 12, 13, 14], [20, 21, 22, 23, 24], [30, 31, 32, 33, 34],
        77, t1, 88, t2,
    );
    r_uac[0xd0..0xe4].copy_from_slice(&a2);
    write_ac_compact(
        &mut r_uac, 0xe8, 0, 0, 0, 0,
        [0; 5], [0; 5], [0; 5],
        0, t_epoch, 0, t_epoch,
    );
    r_uac[0xe8 + 0xd0..0xe8 + 0xe4].copy_from_slice(&a1);
    allocs.insert(1100, r_uac);
    write_word(&mut image, 0x9b0 + 0x8, 1100);
    write_word(&mut image, 0x9b0 + 0x10, 2);
    write_word(&mut image, 0x9b0 + 0x30, 2);

    // Locus child 12 `vlt` @ 0xa18 (ring stride 0xd0, key +0..+20, value 0xb8 at +0x18)
    allocs.insert(1201, b"alpha".to_vec());
    allocs.insert(1202, b"beta".to_vec());
    allocs.insert(1203, b"child vault".to_vec());
    allocs.insert(1204, make_btreeset_leaf(&[s1, s2]));
    let mut f_row = vec![0u8; 0x48];
    f_row[0..20].copy_from_slice(&s2);
    write_word(&mut f_row, 0x18, three_quarters);
    write_word(&mut f_row, 0x18 + 8, 500);
    write_word(&mut f_row, 0x18 + 0x10, (-25i64) as u64);
    write_time(&mut f_row, 0x18 + 0x18, t1);
    write_time(&mut f_row, 0x18 + 0x24, t2);
    allocs.insert(1205, f_row);

    let mut r_vlt = vec![0u8; 2 * 0xd0];
    // vault 0: a1
    r_vlt[0..20].copy_from_slice(&a1);
    let vb0 = 0x18;
    write_word(&mut r_vlt, vb0, 2); // Parent
    write_word(&mut r_vlt, vb0 + 8, 1204);
    write_word(&mut r_vlt, vb0 + 16, 0);
    write_word(&mut r_vlt, vb0 + 24, 2);
    write_word(&mut r_vlt, vb0 + 0x20 + 8, 1201);
    write_word(&mut r_vlt, vb0 + 0x20 + 16, 5);
    write_ring_header(&mut r_vlt, vb0 + 0x50, 1, 1205, 0, 1);
    write_word(&mut r_vlt, vb0 + 0x70, 0.1f64.to_bits());
    write_word(&mut r_vlt, vb0 + 0x78, dur);
    write_time(&mut r_vlt, vb0 + 0x80, t1);
    r_vlt[vb0 + 0x8c..vb0 + 0xa0].copy_from_slice(&a1);
    r_vlt[vb0 + 0xa0..vb0 + 0xb4].copy_from_slice(&s1);
    r_vlt[vb0 + 0xb4] = 0;
    r_vlt[vb0 + 0xb5] = 1;
    r_vlt[vb0 + 0xb6] = 1;
    r_vlt[vb0 + 0xb7] = 1; // VaultStatus::U
    // vault 1: a2
    r_vlt[0xd0..0xd0 + 20].copy_from_slice(&a2);
    let vb1 = 0xd0 + 0x18;
    write_word(&mut r_vlt, vb1, 1); // Child
    write_word(&mut r_vlt, vb1 + 0x20 + 8, 1202);
    write_word(&mut r_vlt, vb1 + 0x20 + 16, 4);
    write_word(&mut r_vlt, vb1 + 0x38 + 8, 1203);
    write_word(&mut r_vlt, vb1 + 0x38 + 16, 11);
    write_word(&mut r_vlt, vb1 + 0x70, neg_zero);
    write_word(&mut r_vlt, vb1 + 0x78, 0);
    write_time(&mut r_vlt, vb1 + 0x80, t2);
    r_vlt[vb1 + 0x8c..vb1 + 0xa0].copy_from_slice(&a2);
    r_vlt[vb1 + 0xa0..vb1 + 0xb4].copy_from_slice(&s2);
    r_vlt[vb1 + 0xb4] = 1;
    r_vlt[vb1 + 0xb5] = 0;
    r_vlt[vb1 + 0xb6] = 0;
    r_vlt[vb1 + 0xb7] = 0; // VaultStatus::D
    allocs.insert(1200, r_vlt);
    write_ring_header(&mut image, 0xa18, 2, 1200, 0, 2);

    // Locus child 15 `msc` @ 0xa38..0xa78
    let mut r_uts = vec![0u8; 2 * 0x20];
    r_uts[0..20].copy_from_slice(&a1);
    write_word(&mut r_uts, 0x18, 11);
    r_uts[0x20..0x20 + 20].copy_from_slice(&a2);
    write_word(&mut r_uts, 0x20 + 0x18, 22);
    allocs.insert(1500, r_uts);
    write_ring_header(&mut image, 0xa38, 2, 1500, 0, 2);
    write_word(&mut image, 0xa38 + 0x20, one_five);
    write_word(&mut image, 0xa38 + 0x28, 300);
    write_word(&mut image, 0xa38 + 0x30, 400);
    image[0xa38 + 0x38] = 1;
    image[0xa38 + 0x39] = 0;
    image[0xa38 + 0x3a] = 1;

    // Slot 3 `agent_tracker` @ 0x3af0..0x3c58
    let mut t3_a = vec![0u8; 2 * 64];
    write_time(&mut t3_a, 0, t1);
    t3_a[12..32].copy_from_slice(&s1);
    t3_a[40..60].copy_from_slice(&a2);
    t3_a[64 + 12..64 + 32].copy_from_slice(&s2);
    t3_a[64 + 40..64 + 60].copy_from_slice(&a1);
    allocs.insert(3001, t3_a);
    write_dense_table(&mut image, 0x3af0, 2, 3001, 2);

    allocs.insert(3003, b"bot1".to_vec());
    let mut ea_vec = vec![0u8; 2 * 56];
    write_word(&mut ea_vec, 8, 3003);
    write_word(&mut ea_vec, 16, 4);
    write_time(&mut ea_vec, 24, t2);
    ea_vec[36..56].copy_from_slice(&s1);
    ea_vec[56 + 36..56 + 56].copy_from_slice(&s2);
    allocs.insert(3002, ea_vec);
    let mut t3_b = vec![0u8; 56];
    write_word(&mut t3_b, 8, 3002);
    write_word(&mut t3_b, 16, 2);
    t3_b[32..52].copy_from_slice(&a1);
    allocs.insert(3004, t3_b);
    write_dense_table(&mut image, 0x3af0 + 72, 1, 3004, 1);

    let mut t3_c = vec![0u8; 48];
    t3_c[8..28].copy_from_slice(&s1);
    t3_c[28..48].copy_from_slice(&a1);
    allocs.insert(3005, t3_c);
    write_dense_table(&mut image, 0x3af0 + 144, 1, 3005, 1);

    let mut nonces = vec![0u8; 16];
    write_word(&mut nonces, 0, 10);
    write_word(&mut nonces, 8, 50);
    allocs.insert(3006, nonces);
    let mut t3_d = vec![0u8; 64];
    write_ring_header(&mut t3_d, 0, 2, 3006, 0, 2);
    t3_d[40..60].copy_from_slice(&a1);
    allocs.insert(3007, t3_d);
    write_dense_table(&mut image, 0x3af0 + 216, 1, 3007, 1);

    let mut pr_entry = [0u8; 32];
    pr_entry[..20].copy_from_slice(&s1);
    write_time(&mut pr_entry, 20, t1);
    allocs.insert(3008, make_set32_leaf(&[pr_entry]));
    let mut t3_e = vec![0u8; 56];
    write_word(&mut t3_e, 8, 3008);
    write_word(&mut t3_e, 16, 0);
    write_word(&mut t3_e, 24, 1);
    t3_e[32..52].copy_from_slice(&a2);
    allocs.insert(3009, t3_e);
    write_dense_table(&mut image, 0x3af0 + 288, 1, 3009, 1);

    // Slot 6 `sub_account_tracker` @ 0x3c58..0x3ce8
    allocs.insert(6001, b"sub-a".to_vec());
    let mut sa_vec = vec![0u8; 64];
    write_word(&mut sa_vec, 8, 6001);
    write_word(&mut sa_vec, 16, 5);
    sa_vec[24..44].copy_from_slice(&s1);
    sa_vec[44..64].copy_from_slice(&a2);
    allocs.insert(6002, sa_vec);
    let mut t6_a = vec![0u8; 2 * 56];
    write_word(&mut t6_a, 8, 6002);
    write_word(&mut t6_a, 16, 1);
    t6_a[32..52].copy_from_slice(&a2);
    t6_a[56 + 32..56 + 52].copy_from_slice(&a1);
    allocs.insert(6003, t6_a);
    write_dense_table(&mut image, 0x3c58, 2, 6003, 2);

    let mut t6_b = vec![0u8; 48];
    t6_b[8..28].copy_from_slice(&s1);
    t6_b[28..48].copy_from_slice(&a2);
    allocs.insert(6004, t6_b);
    write_dense_table(&mut image, 0x3ca0, 1, 6004, 1);

    // Slot 18 `spot_twap_tracker` @ 0x3ce8..0x3d40
    let mut heap18 = vec![0u8; 40];
    write_word(&mut heap18, 0, 7);
    write_time(&mut heap18, 8, t1);
    heap18[20..40].copy_from_slice(&a1);
    allocs.insert(1801, heap18);
    write_word(&mut image, 0x3ce8 + 8, 1801);
    write_word(&mut image, 0x3ce8 + 16, 1);

    let mut inner18_1 = vec![0u8; 112];
    write_word(&mut inner18_1, 0, 7);
    let v18_1 = 8;
    write_word(&mut inner18_1, v18_1, 3); // asset
    write_word(&mut inner18_1, v18_1 + 8, 100); // size
    write_word(&mut inner18_1, v18_1 + 16, dur); // duration
    write_word(&mut inner18_1, v18_1 + 24, 500); // sp
    inner18_1[v18_1 + 32] = 1; // r
    inner18_1[v18_1 + 33] = 0; // upper_r
    inner18_1[v18_1 + 34] = 1; // Side::A = Ask = 1
    write_word(&mut inner18_1, v18_1 + 40, 10); // t
    write_word(&mut inner18_1, v18_1 + 48, 25); // e
    write_word(&mut inner18_1, v18_1 + 56, 250); // upper_e
    write_word(&mut inner18_1, v18_1 + 64, 2); // upper_s
    write_time(&mut inner18_1, v18_1 + 72, t2);
    inner18_1[v18_1 + 84..v18_1 + 104].copy_from_slice(&a1);
    allocs.insert(1802, inner18_1);
    let mut own18_1 = vec![0u8; 56];
    own18_1[0..20].copy_from_slice(&a1);
    write_ring_header(&mut own18_1, 24, 1, 1802, 0, 1);
    allocs.insert(1803, own18_1);
    write_ring_header(&mut image, 0x3ce8 + 24, 1, 1803, 0, 1);

    let mut inner18_2 = vec![0u8; 96];
    write_word(&mut inner18_2, 0, 9);
    let v18_2 = 8;
    write_word(&mut inner18_2, v18_2, 777); // trigger.price
    inner18_2[v18_2 + 8] = 1; // trigger.a
    write_word(&mut inner18_2, v18_2 + 16, 4); // asset
    write_word(&mut inner18_2, v18_2 + 24, 50); // size
    write_word(&mut inner18_2, v18_2 + 32, 0); // duration
    write_word(&mut inner18_2, v18_2 + 40, 0); // sp = None
    inner18_2[v18_2 + 48] = 0; // r
    inner18_2[v18_2 + 49] = 1; // upper_r
    inner18_2[v18_2 + 50] = 0; // Side::B = Bid = 0
    write_word(&mut inner18_2, v18_2 + 56, 15); // upper_t
    inner18_2[v18_2 + 64..v18_2 + 84].copy_from_slice(&a2);
    allocs.insert(1804, inner18_2);
    let mut own18_2 = vec![0u8; 56];
    own18_2[0..20].copy_from_slice(&a2);
    write_ring_header(&mut own18_2, 24, 1, 1804, 0, 1);
    allocs.insert(1805, own18_2);
    write_ring_header(&mut image, 0x3ce8 + 56, 1, 1805, 0, 1);

    // Slots 56 & 57 (`lhvt`, `advt`) @ 0x3d98 & 0x3e50
    let mut populate_sig_tracker = |base_off: usize, id_base: u64, name: &[u8], flag: u8, digest: Option<[u8; 32]>| {
        allocs.insert(id_base, name.to_vec());
        write_word(&mut image, base_off + 8, id_base);
        write_word(&mut image, base_off + 16, name.len() as u64);
        // Keyed (stride 104, key +0..+32, sig at +32)
        let mut keyed = vec![0u8; 104];
        keyed[0..32].copy_from_slice(&d2);
        keyed[32..64].copy_from_slice(&sig_r_le);
        keyed[64..96].copy_from_slice(&sig_s_le);
        keyed[96] = 27;
        allocs.insert(id_base + 1, keyed);
        // Signers (stride 96, key +0..+20, sig at +24)
        let mut signer = vec![0u8; 96];
        signer[0..20].copy_from_slice(&a1);
        signer[24..56].copy_from_slice(&sig_r_le);
        signer[56..88].copy_from_slice(&sig_s_le);
        signer[88] = 27;
        allocs.insert(id_base + 2, signer.clone());
        // Digests (stride 96, key +0..+32, keyed at +32, by_address at +64)
        let mut digests = vec![0u8; 96];
        digests[0..32].copy_from_slice(&d1);
        write_ring_header(&mut digests, 32, 1, id_base + 1, 0, 1);
        write_ring_header(&mut digests, 64, 1, id_base + 2, 0, 1);
        allocs.insert(id_base + 3, digests);
        // Heights (stride 80, key +0..+8, value at +8: votes(+0..+32), state(+32..+65))
        let mut heights = vec![0u8; 80];
        write_word(&mut heights, 0, 100);
        write_ring_header(&mut heights, 8, 1, id_base + 3, 0, 1);
        heights[8 + 0x20] = 0; // RecordState::Digest
        heights[8 + 0x21..8 + 0x41].copy_from_slice(&d1);
        allocs.insert(id_base + 4, heights);
        write_ring_header(&mut image, base_off + 0x18, 1, id_base + 4, 0, 1);
        write_word(&mut image, base_off + 0x38, three_quarters);
        write_word(&mut image, base_off + 0x40, one_five);
        // qrs (0x68 each: height +0, first +8, second +0x28, digest +0x48)
        allocs.insert(id_base + 5, signer);
        let mut qrs = vec![0u8; 0x68];
        write_word(&mut qrs, 0, 100);
        write_ring_header(&mut qrs, 8, 1, id_base + 5, 0, 1);
        qrs[0x48..0x68].copy_from_slice(&d1);
        allocs.insert(id_base + 6, qrs);
        write_word(&mut image, base_off + 0x48 + 8, id_base + 6);
        write_word(&mut image, base_off + 0x48 + 16, 1);
        // htm (Times stride 24: key +0, time +8..+20)
        let mut htm = vec![0u8; 24];
        write_word(&mut htm, 0, 100);
        write_time(&mut htm, 8, t1);
        allocs.insert(id_base + 7, htm);
        write_ring_header(&mut image, base_off + 0x60, 1, id_base + 7, 0, 1);
        write_word(&mut image, base_off + 0x80, 100);
        write_word(&mut image, base_off + 0x88, dur);
        image[base_off + 0x90] = flag;
        if let Some(d) = digest {
            image[base_off + 0x91] = 1;
            image[base_off + 0x92..base_off + 0xb2].copy_from_slice(&d);
        } else {
            image[base_off + 0x91] = 0;
        }
    };
    populate_sig_tracker(0x3d98, 5600, b"lhvt", 1, Some(d2));
    populate_sig_tracker(0x3e50, 5700, b"advt", 0, None);

    // Slot 58 `msc` @ 0x3908..0x3a00
    let b58 = 0x3908;
    image[b58..b58 + 4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, b58 + 8, dur);
    let mut mou0 = vec![0u8; 16];
    write_word(&mut mou0, 0, 1);
    write_word(&mut mou0, 8, 500);
    allocs.insert(5801, mou0);
    write_word(&mut image, b58 + 16 + 8, 5801);
    write_word(&mut image, b58 + 16 + 16, 1);
    let mut mou2 = vec![0u8; 16];
    write_word(&mut mou2, 0, 2);
    write_word(&mut mou2, 8, 600);
    allocs.insert(5802, mou2);
    write_word(&mut image, b58 + 16 + 48 + 8, 5802);
    write_word(&mut image, b58 + 16 + 48 + 16, 1);
    image[b58 + 16 + 72] = 1; // ReferenceOracle

    let mut uta = vec![0u8; 2 * 40];
    uta[0..20].copy_from_slice(&a1);
    write_word(&mut uta, 24, 11);
    uta[24 + 8] = 0;
    uta[40..60].copy_from_slice(&a2);
    write_word(&mut uta, 40 + 24, 22);
    uta[40 + 24 + 8] = 1;
    allocs.insert(5803, uta);
    write_ring_header(&mut image, b58 + 96, 2, 5803, 0, 2);

    let mut vpv = vec![0u8; 2 * 56];
    vpv[0..20].copy_from_slice(&a1);
    write_time(&mut vpv, 20, t1);
    vpv[20 + 12] = 0;
    vpv[56..76].copy_from_slice(&a2);
    write_time(&mut vpv, 56 + 20, t2);
    vpv[56 + 20 + 12] = 1;
    vpv[56 + 20 + 13..56 + 20 + 33].copy_from_slice(&s1);
    allocs.insert(5804, vpv);
    write_ring_header(&mut image, b58 + 128, 2, 5804, 0, 2);

    write_word(&mut image, b58 + 160, 99);
    image[b58 + 168] = 1; // Some((99, true))
    write_word(&mut image, b58 + 176, 4000); // bucket_millis
    write_word(&mut image, b58 + 184, 700); // last_bucket
    write_word(&mut image, b58 + 192, 3000); // aci
    write_word(&mut image, b58 + 200, 2000); // mtpt
    allocs.insert(5805, make_btreeset_leaf(&[s1, s2]));
    write_word(&mut image, b58 + 208, 5805);
    write_word(&mut image, b58 + 216, 0);
    write_word(&mut image, b58 + 224, 2);
    write_time(&mut image, b58 + 232, t1);
    image[b58 + 244] = 1; // tde
    image[b58 + 245] = 0; // tce

    // Slot 9 `staking` @ 0x3f08..0x3f88
    let b9 = 0x3f08;
    let mut del9 = vec![0u8; 32];
    del9[0..20].copy_from_slice(&a1);
    write_word(&mut del9, 24, 500);
    allocs.insert(9001, del9);
    let mut vs9_1 = vec![0u8; 104];
    vs9_1[0..32].copy_from_slice(&d1);
    write_ring_header(&mut vs9_1, 32, 1, 9001, 0, 1);
    vs9_1[32 + 32..32 + 52].copy_from_slice(&s1);
    vs9_1[32 + 52..32 + 72].copy_from_slice(&s2);
    allocs.insert(9002, vs9_1);
    let mut hist9 = vec![0u8; 56];
    write_word(&mut hist9, 0, 1);
    write_ring_header(&mut hist9, 8, 1, 9002, 0, 1);
    write_time(&mut hist9, 8 + 32, t1);
    allocs.insert(9003, hist9);
    write_ring_header(&mut image, b9, 1, 9003, 0, 1);
    // cur_epoch_state at +32..+80
    let mut vs9_2 = vec![0u8; 104];
    vs9_2[0..32].copy_from_slice(&d2);
    vs9_2[32 + 32..32 + 52].copy_from_slice(&a1);
    vs9_2[32 + 52..32 + 72].copy_from_slice(&a2);
    allocs.insert(9004, vs9_2);
    write_ring_header(&mut image, b9 + 32, 1, 9004, 0, 1);
    write_time(&mut image, b9 + 32 + 32, t2);
    write_word(&mut image, b9 + 80, 3600);
    write_word(&mut image, b9 + 88, 1);
    write_word(&mut image, b9 + 96, 2);
    allocs.insert(9005, make_set32_leaf(&[d1, d2]));
    write_word(&mut image, b9 + 104, 9005);
    write_word(&mut image, b9 + 112, 0);
    write_word(&mut image, b9 + 120, 2);

    // Slot 53 `pt` @ 0x3858..0x3908
    let b53 = 0x3858;
    // settings (prp) at +0..+64
    image[b53..b53 + 4].copy_from_slice(&1u32.to_le_bytes()); // b = Some(dur)
    write_word(&mut image, b53 + 8, dur);
    image[b53 + 16..b53 + 20].copy_from_slice(&0u32.to_le_bytes()); // A = None
    write_word(&mut image, b53 + 32, dur); // d
    write_word(&mut image, b53 + 40, one_five); // D
    write_word(&mut image, b53 + 48, three_quarters); // r
    image[b53 + 56] = 1; // a
    // pgp dense map at +64..+136 (stride 64: w(+0), u(+8), C(+16), P(+24), key(+40..+60))
    let mut pgp53 = vec![0u8; 64];
    write_word(&mut pgp53, 0, 11);
    write_word(&mut pgp53, 8, 22);
    write_word(&mut pgp53, 16, (-33i64) as u64);
    write_word(&mut pgp53, 24, 44);
    pgp53[40..60].copy_from_slice(&a2);
    allocs.insert(5301, pgp53);
    write_dense_table(&mut image, b53 + 64, 1, 5301, 1);
    // gpa Vec at +136..+160 (80B entries)
    let mut gpa53 = vec![0u8; 80];
    gpa53[0..4].copy_from_slice(&1u32.to_le_bytes()); // end_gas_wei Some
    write_word(&mut gpa53, 8, 300);
    write_word(&mut gpa53, 16, 1000); // bucket_millis
    write_word(&mut gpa53, 24, 10); // last_bucket
    write_word(&mut gpa53, 32, 2); // ratio
    write_word(&mut gpa53, 40, 200); // start_gas_wei
    write_word(&mut gpa53, 48, 5); // token
    write_word(&mut gpa53, 56, 50); // min_gas
    gpa53[64] = 1; // cw = Some([10, 0, 0, 1])
    gpa53[65..69].copy_from_slice(&[10, 0, 0, 1]);
    gpa53[69] = 0; // pw = None
    allocs.insert(5302, gpa53);
    write_word(&mut image, b53 + 136, 1); // cap
    write_word(&mut image, b53 + 144, 5302); // ptr
    write_word(&mut image, b53 + 152, 1); // len
    write_word(&mut image, b53 + 160, 99); // gpc.gm
    write_word(&mut image, b53 + 168, 555); // mdb

    // Locus child 3 `ftr` @ 0x7d8..0x968
    let bf = 0x7d8;
    // book @ +0..+0xb0
    let mut vip_row = vec![0u8; 0x30];
    write_word(&mut vip_row, 0, three_quarters);
    write_word(&mut vip_row, 8, one_five);
    write_word(&mut vip_row, 16, 0);
    write_word(&mut vip_row, 24, dur);
    write_word(&mut vip_row, 0x20, 1000);
    write_word(&mut vip_row, 0x28, three_quarters);
    allocs.insert(3301, vip_row);
    write_word(&mut image, bf + 8, 3301);
    write_word(&mut image, bf + 0x10, 1);
    let mut mm_row = vec![0u8; 0x10];
    write_word(&mut mm_row, 0, three_quarters);
    write_word(&mut mm_row, 8, neg_zero);
    allocs.insert(3302, mm_row);
    write_word(&mut image, bf + 0x18 + 8, 3302);
    write_word(&mut image, bf + 0x18 + 0x10, 1);
    let mut sd_row = vec![0u8; 0x10];
    write_word(&mut sd_row, 0, one_five);
    write_word(&mut sd_row, 8, three_quarters);
    allocs.insert(3303, sd_row);
    write_word(&mut image, bf + 0x30 + 8, 3303);
    write_word(&mut image, bf + 0x30 + 0x10, 1);
    let mut edf = vec![0u8; 0x20];
    edf[0..20].copy_from_slice(&a1);
    write_word(&mut edf, 0x18, three_quarters);
    allocs.insert(3304, edf);
    write_ring_header(&mut image, bf + 0x48, 1, 3304, 0, 1);
    write_word(&mut image, bf + 0x68, neg_zero);
    write_word(&mut image, bf + 0x70, three_quarters);
    write_word(&mut image, bf + 0x78, one_five);
    write_word(&mut image, bf + 0x80, dur);
    write_word(&mut image, bf + 0x88, three_quarters);
    write_word(&mut image, bf + 0x90, one_five);
    image[bf + 0x98..bf + 0xac].copy_from_slice(&s1);
    image[bf + 0xac] = 1;
    // user_states table @ +0xb0 (stride 0x100, key +0xe8)
    let mut f_shares = vec![0u8; 0x20];
    f_shares[0..20].copy_from_slice(&a1);
    write_word(&mut f_shares, 0x18, 42);
    allocs.insert(3305, f_shares);
    let mut f_tok = vec![0u8; 0x38];
    write_word(&mut f_tok, 0, 1);
    for (i, v) in [10, 20, 30, 40, 50, 60].into_iter().enumerate() {
        write_word(&mut f_tok, 8 + i * 8, v);
    }
    allocs.insert(3306, f_tok);
    let mut fu_row = vec![0u8; 0x100];
    fu_row[0..4].copy_from_slice(&1u32.to_le_bytes()); // fee = Some
    write_word(&mut fu_row, 8, three_quarters);
    write_word(&mut fu_row, 16, one_five);
    write_word(&mut fu_row, 24, 0);
    write_word(&mut fu_row, 32, dur);
    write_word(&mut fu_row, 8 + 0x20, one_five); // b
    write_word(&mut fu_row, 8 + 0x28, one_five); // trial.b[0]
    let d_trial = parse_time("2024-07-15T00:00:00").unwrap().date.packed;
    fu_row[8 + 0x68..8 + 0x6c].copy_from_slice(&d_trial.to_le_bytes());
    write_word(&mut fu_row, 8 + 0x70, three_quarters); // s
    write_ring_header(&mut fu_row, 0x80, 1, 3305, 0, 1);
    write_ring_header(&mut fu_row, 0xa0, 1, 3306, 0, 1);
    let d_last = parse_time("2024-07-16T00:00:00").unwrap().date.packed;
    fu_row[0xc0..0xc4].copy_from_slice(&d_last.to_le_bytes());
    fu_row[0xc4] = 1; // r = Some(s1)
    fu_row[0xc5..0xd9].copy_from_slice(&s1);
    fu_row[0xe8..0xfc].copy_from_slice(&a2);
    allocs.insert(3307, fu_row);
    write_dense_table(&mut image, bf + 0xb0, 1, 3307, 1);
    // referrer_states @ +0xf8 (stride 0x68, key +0..+20, value +0x18)
    allocs.insert(3308, b"REF1".to_vec());
    let mut f_stamps = vec![0u8; 0x20];
    f_stamps[0..20].copy_from_slice(&a1);
    write_time(&mut f_stamps, 0x14, t1);
    allocs.insert(3309, f_stamps);
    let mut ref_row = vec![0u8; 0x68];
    ref_row[0..20].copy_from_slice(&s1);
    write_word(&mut ref_row, 0x18 + 8, 3308);
    write_word(&mut ref_row, 0x18 + 16, 4);
    write_ring_header(&mut ref_row, 0x18 + 0x18, 1, 3309, 0, 1);
    write_word(&mut ref_row, 0x18 + 0x38, 5);
    write_word(&mut ref_row, 0x18 + 0x40, 7);
    write_word(&mut ref_row, 0x18 + 0x48, 9);
    allocs.insert(3310, ref_row);
    write_ring_header(&mut image, bf + 0xf8, 1, 3310, 0, 1);
    // code_to_referrer @ +0x118 (stride 0x30: String key +0..+24, Addr val +0x18)
    allocs.insert(3311, b"REF1".to_vec());
    let mut alias_row = vec![0u8; 0x30];
    write_word(&mut alias_row, 8, 3311);
    write_word(&mut alias_row, 16, 4);
    alias_row[0x18..0x18 + 20].copy_from_slice(&s1);
    allocs.insert(3312, alias_row);
    write_ring_header(&mut image, bf + 0x118, 1, 3312, 0, 1);
    // collected_builder_fees @ +0x138 (stride 0x38 -> inner stride 0x10)
    let mut cbf_in = vec![0u8; 0x10];
    write_word(&mut cbf_in, 0, 2);
    write_word(&mut cbf_in, 8, 333);
    allocs.insert(3313, cbf_in);
    let mut cbf_out = vec![0u8; 0x38];
    cbf_out[0..20].copy_from_slice(&a1);
    write_ring_header(&mut cbf_out, 0x18, 1, 3313, 0, 1);
    allocs.insert(3314, cbf_out);
    write_ring_header(&mut image, bf + 0x138, 1, 3314, 0, 1);
    // unrewarded_users set @ +0x158
    allocs.insert(3315, make_btreeset_leaf(&[s1, s2]));
    write_word(&mut image, bf + 0x158, 3315);
    write_word(&mut image, bf + 0x160, 0);
    write_word(&mut image, bf + 0x168, 2);
    write_word(&mut image, bf + 0x170, 1234);
    write_word(&mut image, bf + 0x178, (-777i64) as u64);
    write_word(&mut image, bf + 0x180, 888);
    image[bf + 0x188] = 1;

    // Locus child 8 `blp` @ 0x670..0x7c0
    let bb = 0x670;
    // ledger (child 12) @ +0..+0x58
    image[bb..bb + 4].copy_from_slice(&1u32.to_le_bytes()); // e = Some(dur)
    write_word(&mut image, bb + 8, dur);
    let mut er_row = vec![0u8; 0x30];
    er_row[0..4].copy_from_slice(&1u32.to_le_bytes()); // c = Some(202)
    write_word(&mut er_row, 8, 202);
    write_word(&mut er_row, 0x10, 101); // p
    write_word(&mut er_row, 0x18, 0); // upper_p = None
    write_word(&mut er_row, 0x28, 9); // key
    allocs.insert(8801, er_row);
    write_dense_table(&mut image, bb + 0x10, 1, 8801, 1);
    // pools (child 9) @ +0x58..+0x88
    let mut pool_row = vec![0u8; 0xb8];
    write_word(&mut pool_row, 0, 2); // key
    let pv = 8;
    pool_row[pv..pv + 4].copy_from_slice(&1u32.to_le_bytes()); // v = Some(77)
    write_word(&mut pool_row, pv + 8, 77);
    write_word(&mut pool_row, pv + 0x10, 500); // o
    write_word(&mut pool_row, pv + 0x18, 11); // t
    write_word(&mut pool_row, pv + 0x20, 12); // P
    write_word(&mut pool_row, pv + 0x28, 13); // pc
    write_word(&mut pool_row, pv + 0x30, 14); // M
    write_word(&mut pool_row, pv + 0x38, 0); // m = None
    for (li, vals) in [(0usize, [1, 2, 3, 4]), (1usize, [5, 6, 7, 8])] {
        for (vi, v) in vals.into_iter().enumerate() {
            write_word(&mut pool_row, pv + 0x40 + li * 0x20 + vi * 8, v);
        }
    }
    for (ci, v) in [21, 22, 23, 24].into_iter().enumerate() {
        write_word(&mut pool_row, pv + 0x80 + ci * 8, v);
    }
    write_time(&mut pool_row, pv + 0xa0, t1);
    allocs.insert(8802, pool_row);
    write_ring_header(&mut image, bb + 0x58, 1, 8802, 0, 1);
    write_word(&mut image, bb + 0x58 + 0x20, 4); // r.p
    image[bb + 0x58 + 0x28] = 1; // r.u
    // users (child 21) @ +0x88..+0xa8 (stride 0x50, val +0x18: map +0..+32, o.n +0x20, o.t +0x28)
    let mut slot_row = vec![0u8; 0x28];
    write_word(&mut slot_row, 0, 2);
    for (i, v) in [31, 32, 33, 34].into_iter().enumerate() {
        write_word(&mut slot_row, 8 + i * 8, v);
    }
    allocs.insert(8803, slot_row);
    let mut bu_row = vec![0u8; 0x50];
    bu_row[0..20].copy_from_slice(&a1);
    write_ring_header(&mut bu_row, 0x18, 1, 8803, 0, 1);
    write_word(&mut bu_row, 0x18 + 0x20, 3);
    write_time(&mut bu_row, 0x18 + 0x28, t1);
    allocs.insert(8804, bu_row);
    write_ring_header(&mut image, bb + 0x88, 1, 8804, 0, 1);
    // pairs (+0xa8..+0xf8): +0 = m/bucket_millis, +8 = n/last_bucket
    for (off, m, n) in [
        (0xa8, 1000, 1),
        (0xb8, 2000, 2),
        (0xc8, 3000, 3),
        (0xd8, 5000, 5),
        (0xe8, 6000, 6),
    ] {
        write_word(&mut image, bb + off, m);
        write_word(&mut image, bb + off + 8, n);
    }
    write_word(&mut image, bb + 0xf8, 4);
    write_time(&mut image, bb + 0xf8 + 8, t2);
    write_word(&mut image, bb + 0x110, 10); // pmmt
    write_word(&mut image, bb + 0x118, 20); // pmmu
    write_word(&mut image, bb + 0x120, 30); // pmv
    write_word(&mut image, bb + 0x128, (-99i64) as u64); // pma
    write_word(&mut image, bb + 0x130, three_quarters); // p
    write_word(&mut image, bb + 0x138, one_five); // n
    write_word(&mut image, bb + 0x140, 700); // mbs
    image[bb + 0x148] = 1; // dp
    image[bb + 0x149] = 0; // du
    image[bb + 0x14a] = 1; // o
    image[bb + 0x14b] = 0; // os
    image[bb + 0x14c] = 1; // e
    image[bb + 0x14d] = 1; // bwo

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    // --- 3. Assert 100% EXACT ReductionNode & canonical byte equality across ALL 16 slots! ---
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

    for child in EXTENDED_LOCUS {
        let named_child = named_report.locus_children().nth(child).unwrap();
        let compact_child = compact_report.locus_children().nth(child).unwrap();
        let named_node = named_child
            .capture
            .unwrap_or_else(|| panic!("named locus 0.{child} ({}) missing", named_child.field));
        let compact_node = compact_child
            .capture
            .unwrap_or_else(|| panic!("compact locus 0.{child} ({}) missing", compact_child.field));
        assert_eq!(
            named_node, compact_node,
            "Locus child 0.{child} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_child.field
        );
        assert_eq!(
            encode_reduction_node(named_node).unwrap(),
            encode_reduction_node(compact_node).unwrap(),
            "encoded bytes mismatch on Locus 0.{child}"
        );
    }
}

#[test]
fn populated_locus_cls_scl_and_full_slot_zero_match_compact_exchange_visitors() {
    let mp_bin = |b: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(b.len() + 2);
        out.push(0xc4);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
        out
    };
    let next_id = std::cell::Cell::new(50_000u64);
    let mut allocs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_str = |buf: &mut [u8], at: usize, s: &str, allocs: &mut BTreeMap<u64, Vec<u8>>, next: &std::cell::Cell<u64>| {
        if s.is_empty() {
            write_word(buf, at, 0);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, 0);
        } else {
            let id = next.get();
            next.set(id + 1);
            allocs.insert(id, s.as_bytes().to_vec());
            write_word(buf, at, s.len() as u64);
            write_word(buf, at + 8, id);
            write_word(buf, at + 16, s.len() as u64);
        }
    };
    let write_vec = |buf: &mut [u8], at: usize, len: u64, ptr_id: u64| {
        write_word(buf, at, len);
        write_word(buf, at + 8, ptr_id);
        write_word(buf, at + 16, len);
    };
    let write_u64_set = |buf: &mut [u8], at: usize, vals: &[u64], allocs: &mut BTreeMap<u64, Vec<u8>>, next: &std::cell::Cell<u64>| {
        if vals.is_empty() {
            write_word(buf, at, 0);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, 0);
            return;
        }
        let mut node = vec![0u8; 0x68];
        for (i, &v) in vals.iter().enumerate() {
            write_word(&mut node, 8 + i * 8, v);
        }
        node[0x62..0x64].copy_from_slice(&(vals.len() as u16).to_le_bytes());
        let id = next.get();
        next.set(id + 1);
        allocs.insert(id, node);
        write_word(buf, at, id);
        write_word(buf, at + 8, 0);
        write_word(buf, at + 16, vals.len() as u64);
    };
    let write_addr_set = |buf: &mut [u8], at: usize, addrs: &[[u8; 20]], allocs: &mut BTreeMap<u64, Vec<u8>>, next: &std::cell::Cell<u64>| {
        if addrs.is_empty() {
            write_word(buf, at, 0);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, 0);
            return;
        }
        let mut node = vec![0u8; 0xe8];
        for (i, addr) in addrs.iter().enumerate() {
            node[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(addr);
        }
        node[0xe6..0xe8].copy_from_slice(&(addrs.len() as u16).to_le_bytes());
        let id = next.get();
        next.set(id + 1);
        allocs.insert(id, node);
        write_word(buf, at, id);
        write_word(buf, at + 8, 0);
        write_word(buf, at + 16, addrs.len() as u64);
    };
    let write_day = |buf: &mut [u8], at: usize, date: &str| {
        let t = parse_time(&format!("{date}T00:00:00")).unwrap();
        buf[at..at + 4].copy_from_slice(&t.date.packed.to_le_bytes());
    };
    let niche_none: u64 = 1 << 63;

    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let a4 = [0x44u8; 20];
    let t1 = "2024-06-01T12:34:56.123456789";
    let t2 = "2024-06-02T00:00:00";
    let t_epoch = "1970-01-01T00:00:00";
    let d1 = "2024-06-01";
    let d2 = "2024-06-02";
    let f_half = 0.5f64.to_bits();
    let f_quarter = 0.25f64.to_bits();
    let f_one_five = 1.5f64.to_bits();
    let tok_id: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80,
    ];
    let tok_id_str = "0x0123456789abcdef1020304050607080";

    // --- 1. Build ALL 16 Locus children in named MessagePack ---
    let ctx_rmp = mp_map(&[
        (mp_str("hardfork_height"), mp_u64(100)),
        (
            mp_str("hardfork"),
            mp_map(&[(mp_str("version"), mp_u64(2)), (mp_str("round"), mp_u64(5))]),
        ),
        (mp_str("height"), mp_u64(HEIGHT)),
        (mp_str("tx_index"), mp_u64(4)),
        (mp_str("round"), mp_u64(7)),
        (mp_str("time"), mp_str(t1)),
        (mp_str("prev_time"), mp_str(t2)),
        (mp_str("next_oid"), mp_u64(11)),
        (mp_str("next_lid"), mp_u64(12)),
        (mp_str("next_twap_id"), mp_u64(13)),
        (mp_str("system_nonce"), mp_u64(14)),
        (mp_str("use_system_nonce"), mp_bool(true)),
        (mp_str("mac"), mp_u64(15)),
    ]);
    let chn_rmp = mp_str("Mainnet");
    let pdl_rmp = mp_bool(true);
    let qus_rmp = mp_array(&[mp_addr(&a1), mp_addr(&a2)]);
    let hcm_rmp = mp_str("reduceOnly");
    let pmu_rmp = mp_u64(42);

    // Minimal valid 0.3 ftr, 0.4 ust, 0.7 uaR, 0.8 blp, 0.10 ctr, 0.11 uac, 0.12 vlt, 0.15 msc
    let zero_rates = || {
        mp_array(&[
            mp_f64_bits(0),
            mp_f64_bits(0),
            mp_f64_bits(0),
            mp_f64_bits(0),
        ])
    };
    let zero_addr = [0u8; 20];
    let ftr_rmp = mp_map(&[
        (
            mp_str("fee_schedule"),
            mp_map(&[
                (mp_str("rates"), zero_rates()),
                (mp_str("tiers"), mp_map(&[(mp_str("vip"), mp_array(&[])), (mp_str("mm"), mp_array(&[]))])),
                (mp_str("referral_discount"), mp_f64_bits(0)),
                (mp_str("referrer_keep"), mp_f64_bits(0)),
                (mp_str("destination"), mp_addr(&zero_addr)),
                (mp_str("extra_destination_fractions"), mp_map(&[])),
                (mp_str("stake_discount_tiers"), mp_map(&[(mp_str("tiers"), mp_array(&[]))])),
                (mp_str("weigh_spot_volume_double"), mp_bool(false)),
            ]),
        ),
        (mp_str("unrewarded_users"), mp_array(&[])),
        (mp_str("user_states"), mp_array(&[])),
        (mp_str("referrer_states"), mp_map(&[])),
        (mp_str("code_to_referrer"), mp_map(&[])),
        (mp_str("referral_bucket_millis"), mp_u64(1000)),
        (mp_str("total_fees_collected"), mp_u64(0)),
        (mp_str("total_spot_fees_collected"), mp_u64(0)),
        (mp_str("collected_builder_fees"), mp_map(&[])),
        (mp_str("trials_disabled"), mp_bool(false)),
    ]);
    let blp_rmp = mp_map(&[
        (mp_str("dp"), mp_bool(false)),
        (mp_str("du"), mp_bool(false)),
        (mp_str("o"), mp_bool(false)),
        (mp_str("os"), mp_bool(false)),
        (mp_str("pmmt"), mp_u64(0)),
        (mp_str("pmmu"), mp_u64(0)),
        (mp_str("e"), mp_bool(false)),
        (mp_str("pmv"), mp_u64(0)),
        (mp_str("pma"), mp_u64(0)),
        (
            mp_str("r"),
            mp_map(&[(mp_str("p"), mp_u64(0)), (mp_str("t"), mp_map(&[]))]),
        ),
        (mp_str("p"), mp_f64_bits(0)),
        (mp_str("n"), mp_f64_bits(0)),
        (mp_str("b"), mp_map(&[])),
        (mp_str("bog"), mp_map(&[(mp_str("last_bucket"), mp_u64(0)), (mp_str("bucket_millis"), mp_u64(1000))])),
        (mp_str("pmdl"), mp_map(&[(mp_str("m"), mp_u64(1000))])),
        (mp_str("pml"), mp_map(&[(mp_str("m"), mp_u64(1000))])),
        (mp_str("uobc"), mp_map(&[])),
        (mp_str("ubgl"), mp_map(&[(mp_str("m"), mp_u64(1000))])),
        (mp_str("ubul"), mp_map(&[(mp_str("m"), mp_u64(1000))])),
        (mp_str("bwo"), mp_bool(false)),
        (mp_str("mbs"), mp_u64(0)),
        (mp_str("u"), mp_map(&[])),
    ]);
    let empty_arr = mp_array(&[]);
    let empty_map = mp_map(&[]);
    let empty_msc = mp_map(&[
        (mp_str("apw"), mp_f64_bits(0)),
        (mp_str("ape"), mp_bool(false)),
        (mp_str("tse"), mp_bool(false)),
        (mp_str("mts"), mp_u64(0)),
        (mp_str("nts"), mp_u64(0)),
        (mp_str("uts"), mp_map(&[])),
        (mp_str("scri"), mp_bool(false)),
    ]);

    // --- Rich populated Locus 0.2 `scl` (all 14 fields!) ---
    let scl_rmp = mp_map(&[
        (
            mp_str("meta"),
            mp_map(&[
                (
                    mp_str("spot_infos"),
                    mp_array(&[mp_map(&[
                        (mp_str("tokens"), mp_array(&[mp_u64(1), mp_u64(0)])),
                        (mp_str("deploy_time"), mp_str(t1)),
                    ])]),
                ),
                (
                    mp_str("token_infos"),
                    mp_array(&[mp_map(&[
                        (mp_str("deployer"), mp_addr(&a1)),
                        (
                            mp_str("spec"),
                            mp_map(&[
                                (mp_str("name"), mp_str("HYPE")),
                                (mp_str("szDecimals"), mp_u64(2)),
                                (mp_str("weiDecimals"), mp_u64(8)),
                            ]),
                        ),
                        (mp_str("spots"), mp_array(&[mp_u64(10), mp_u64(20)])),
                        (mp_str("deploy_time"), mp_str(t1)),
                        (mp_str("deploy_gas_wei"), mp_u64(500)),
                        (mp_str("deploy_gas_token"), mp_u64(0)),
                        (
                            mp_str("evm_contract"),
                            mp_map(&[
                                (mp_str("address"), mp_addr(&a2)),
                                (mp_str("evm_extra_wei_decimals"), mp_i64(-2)),
                            ]),
                        ),
                        (mp_str("full_name"), mp_str("Hyperliquid")),
                        (mp_str("seeded_usdc"), mp_u64(999)),
                        (mp_str("non_circulating_users"), mp_array(&[mp_addr(&a3)])),
                        (mp_str("deployer_trading_fee_share"), mp_u64(50)),
                        (mp_str("frozen_users"), mp_array(&[mp_addr(&a4)])),
                        (
                            mp_str("annotation"),
                            mp_map(&[
                                (mp_str("l"), mp_str(t2)),
                                (mp_str("c"), mp_str("l1")),
                                (mp_str("d"), mp_str("native")),
                                (mp_str("n"), mp_str("HYPE Token")),
                                (mp_str("k"), mp_array(&[mp_str("dex"), mp_str("l1")])),
                            ]),
                        ),
                    ])]),
                ),
                (mp_str("token_id_to_token"), mp_map(&[(mp_str(tok_id_str), mp_u64(1))])),
                (mp_str("canonical_tokens2"), mp_array(&[mp_u64(0), mp_u64(1)])),
                (mp_str("allow_duplicate_token_names"), mp_bool(true)),
                (mp_str("token_to_approx_usdc_pxs"), mp_map(&[(mp_u64(1), mp_u64(1234))])),
                (mp_str("liquid_base_tokens"), mp_array(&[mp_u64(1), mp_u64(5)])),
                (mp_str("token_name_to_canonical_deployer"), mp_map(&[(mp_str("HYPE"), mp_addr(&a1))])),
                (mp_str("token_to_first_time_enabled_as_quote"), mp_map(&[(mp_u64(0), mp_str(t1))])),
                (mp_str("liquid_quote_tokens"), mp_array(&[mp_u64(0)])),
                (
                    mp_str("quote_token_to_status"),
                    mp_map(&[(mp_u64(0), mp_str("Enabled")), (mp_u64(2), mp_str("Disabled"))]),
                ),
                (
                    mp_str("outr"),
                    mp_map(&[
                        (mp_str("nou"), mp_u64(1)),
                        (mp_str("nqu"), mp_u64(2)),
                        (mp_str("fs"), mp_f64_bits(f_half)),
                        (mp_str("l"), mp_bool(true)),
                        (mp_str("ndo"), mp_u64(3)),
                        (mp_str("mut"), mp_u64(4)),
                        (mp_str("uoa"), mp_bool(false)),
                        (mp_str("mdo"), mp_u64(5)),
                        (mp_str("mdod"), mp_u64(6)),
                        (mp_str("mnd"), mp_u64(7)),
                        (mp_str("mao"), mp_u64(8)),
                        (mp_str("mnao"), mp_u64(9)),
                        (mp_str("mnaq"), mp_u64(10)),
                        (mp_str("den"), mp_bool(true)),
                        (
                            mp_str("tem"),
                            mp_map(&[(
                                mp_str("ntt"),
                                mp_map(&[
                                    (
                                        mp_str("t_a"),
                                        mp_map(&[
                                            (
                                                mp_str("r"),
                                                mp_map(&[(
                                                    mp_str("StandaloneOutcome"),
                                                    mp_map(&[(
                                                        mp_str("side_names"),
                                                        mp_array(&[mp_str("yes"), mp_str("no")]),
                                                    )]),
                                                )]),
                                            ),
                                            (mp_str("n"), mp_str("bin")),
                                            (mp_str("d"), mp_str("desc-a")),
                                            (
                                                mp_str("k"),
                                                mp_map(&[
                                                    (mp_str("k1"), mp_str("dateTime")),
                                                    (mp_str("k2"), mp_str("uDecimal")),
                                                ]),
                                            ),
                                        ]),
                                    ),
                                    (
                                        mp_str("t_b"),
                                        mp_map(&[
                                            (mp_str("r"), mp_str("Question")),
                                            (mp_str("n"), mp_str("q")),
                                            (mp_str("d"), mp_str("desc-b")),
                                            (mp_str("k"), mp_map(&[])),
                                        ]),
                                    ),
                                    (
                                        mp_str("t_c"),
                                        mp_map(&[
                                            (
                                                mp_str("r"),
                                                mp_map(&[(
                                                    mp_str("QuestionOutcome"),
                                                    mp_map(&[(mp_str("parent"), mp_str("t_b"))]),
                                                )]),
                                            ),
                                            (mp_str("n"), mp_str("qo")),
                                            (mp_str("d"), mp_str("desc-c")),
                                            (mp_str("k"), mp_map(&[(mp_str("k3"), mp_str("hlPerp"))])),
                                        ]),
                                    ),
                                ]),
                            )]),
                        ),
                        (
                            mp_str("dts"),
                            mp_map(&[(
                                mp_addr(&a1),
                                mp_map(&[
                                    (mp_str("at"), mp_str(t1)),
                                    (mp_str("ndo"), mp_u64(2)),
                                    (mp_str("vnm"), mp_str("venue1")),
                                    (mp_str("a"), mp_bool(true)),
                                    (
                                        mp_str("sd"),
                                        mp_map(&[
                                            (
                                                mp_str("registerAndAssociateNamedOutcomeFromTemplate"),
                                                mp_array(&[mp_addr(&a2)]),
                                            ),
                                            (mp_str("settleQuestion"), mp_array(&[mp_addr(&a3)])),
                                        ]),
                                    ),
                                ]),
                            )]),
                        ),
                        (mp_str("utd"), mp_array(&[mp_u64(77)])),
                        (mp_str("tto"), mp_array(&[mp_array(&[mp_u64(11), mp_u64(22)])])),
                        (mp_str("otq"), mp_array(&[mp_array(&[mp_u64(33), mp_u64(44)])])),
                        (
                            mp_str("ots"),
                            mp_array(&[mp_array(&[
                                mp_u64(55),
                                mp_map(&[
                                    (
                                        mp_str("s"),
                                        mp_array(&[
                                            mp_map(&[(mp_str("t"), mp_u64(1)), (mp_str("n"), mp_str("Y"))]),
                                            mp_map(&[(mp_str("t"), mp_u64(2)), (mp_str("n"), mp_str("N"))]),
                                        ]),
                                    ),
                                    (mp_str("n"), mp_str("out1")),
                                    (mp_str("d"), mp_str("d1")),
                                    (mp_str("D"), mp_addr(&a1)),
                                    (mp_str("f"), mp_f64_bits(f_quarter)),
                                ]),
                            ])]),
                        ),
                        (
                            mp_str("qts"),
                            mp_array(&[mp_array(&[
                                mp_u64(66),
                                mp_map(&[
                                    (mp_str("N"), mp_str("q1")),
                                    (mp_str("D"), mp_str("qd1")),
                                    (mp_str("u"), mp_u64(9)),
                                    (mp_str("o"), mp_array(&[mp_u64(1)])),
                                    (mp_str("so"), mp_array(&[mp_u64(2)])),
                                ]),
                            ])]),
                        ),
                    ]),
                ),
                (
                    mp_str("ta2"),
                    mp_map(&[(
                        mp_u64(1),
                        mp_map(&[
                            (mp_str("tes"), mp_addr(&a1)),
                            (mp_str("trs"), mp_addr(&a2)),
                            (mp_str("tea"), mp_bin(&a3)),
                            (mp_str("erc"), mp_bin(&a4)),
                            (mp_str("ie"), mp_bool(true)),
                            (mp_str("wo"), mp_map(&[(mp_str(d1), mp_u64(300))])),
                            (mp_str("ts"), mp_u64(1000)),
                            (
                                mp_str("h"),
                                mp_map(&[(
                                    mp_str(d2),
                                    mp_map(&[
                                        (mp_str("s"), mp_u64(10)),
                                        (mp_str("r"), mp_f64_bits(f_one_five)),
                                        (mp_str("i"), mp_u64(20)),
                                        (mp_str("a"), mp_bool(true)),
                                    ]),
                                )]),
                            ),
                        ]),
                    )]),
                ),
                (mp_str("dtl"), mp_array(&[mp_array(&[mp_addr(&a1), mp_str("label1")])])),
            ]),
        ),
        (
            mp_str("user_states"),
            mp_array(&[mp_array(&[
                mp_addr(&a1),
                mp_map(&[
                    (
                        mp_str("b"),
                        mp_map(&[(
                            mp_u64(1),
                            mp_map(&[
                                (mp_str("t"), mp_u64(500)),
                                (mp_str("h"), mp_u64(100)),
                                (mp_str("e"), mp_u64(400)),
                            ]),
                        )]),
                    ),
                    (
                        mp_str("D"),
                        mp_map(&[(
                            mp_str(d1),
                            mp_map(&[(mp_str("a"), mp_u64(7)), (mp_str("c"), mp_u64(8))]),
                        )]),
                    ),
                    (mp_str("S"), mp_map(&[(mp_str("s"), mp_u64(9)), (mp_str("r"), mp_u64(10))])),
                ]),
            ])]),
        ),
        (
            mp_str("daily_exchange_scaled_and_raw_vlms"),
            mp_map(&[(
                mp_str(d1),
                mp_map(&[(mp_str("s"), mp_u64(111)), (mp_str("r"), mp_u64(222))]),
            )]),
        ),
        (
            mp_str("token_to_genesis"),
            mp_map(&[(
                mp_u64(1),
                mp_map(&[
                    (mp_str("user_balances"), mp_map(&[(mp_addr(&a1), mp_u64(777))])),
                    (mp_str("existing_token_balances"), mp_map(&[(mp_u64(0), mp_u64(888))])),
                    (mp_str("blacklist_users"), mp_array(&[mp_addr(&a4)])),
                ]),
            )]),
        ),
        (mp_str("token_to_max_supply"), mp_map(&[(mp_u64(1), mp_u64(1_000_000))])),
        (mp_str("token_fees_collected"), mp_map(&[(mp_u64(0), mp_u64(55))])),
        (mp_str("native_token"), mp_u64(1)),
        (mp_str("spot_dusting_opted_out_users"), mp_array(&[mp_addr(&a2)])),
        (
            mp_str("evm_transfer_escrows"),
            mp_map(&[(mp_addr(&a1), mp_map(&[(mp_u64(1), mp_u64(333))]))]),
        ),
        (mp_str("eec"), mp_map(&[(mp_str("n"), mp_u64(4)), (mp_str("t"), mp_str(t2))])),
        (mp_str("eebl"), mp_map(&[(mp_str("n"), mp_u64(5)), (mp_str("m"), mp_u64(5000))])),
        (
            mp_str("token_to_pending_evm_contract"),
            mp_map(&[(
                mp_u64(2),
                mp_map(&[
                    (mp_str("address"), mp_addr(&a3)),
                    (mp_str("evm_extra_wei_decimals"), mp_i64(4)),
                ]),
            )]),
        ),
        (mp_str("pmr"), mp_map(&[(mp_addr(&a1), mp_array(&[mp_u64(3), mp_u64(9)]))])),
        (
            mp_str("soh"),
            mp_map(&[
                (
                    mp_str("sots"),
                    mp_array(&[mp_array(&[
                        mp_u64(7),
                        mp_map(&[
                            (
                                mp_str("o"),
                                mp_map(&[
                                    (
                                        mp_str("s"),
                                        mp_array(&[
                                            mp_map(&[(mp_str("t"), mp_u64(10)), (mp_str("n"), mp_str("A"))]),
                                            mp_map(&[(mp_str("t"), mp_u64(11)), (mp_str("n"), mp_str("B"))]),
                                        ]),
                                    ),
                                    (mp_str("n"), mp_str("so1")),
                                    (mp_str("d"), mp_str("sd1")),
                                    (mp_str("D"), mp_nil()),
                                    (mp_str("f"), mp_f64_bits(f_half)),
                                ]),
                            ),
                            (mp_str("f"), mp_f64_bits(f_one_five)),
                            (mp_str("d"), mp_str("settled")),
                        ]),
                    ])]),
                ),
                (mp_str("sotq"), mp_array(&[mp_array(&[mp_u64(7), mp_u64(8)])])),
                (
                    mp_str("sqts"),
                    mp_array(&[mp_array(&[
                        mp_u64(8),
                        mp_map(&[
                            (mp_str("N"), mp_str("sq1")),
                            (mp_str("D"), mp_str("sqd1")),
                            (mp_str("u"), mp_u64(12)),
                            (mp_str("o"), mp_array(&[mp_u64(7)])),
                        ]),
                    ])]),
                ),
                (mp_str("sqp"), mp_array(&[mp_u64(101), mp_u64(102)])),
                (mp_str("sqpq"), mp_array(&[mp_u64(201)])),
            ]),
        ),
    ]);

    // --- Rich populated Locus 0.1 `cls` (2 rows: Row 0 = Main, Row 1 = Hip3!) ---
    let err_guard_rmp = |dur: u64, ft: Option<&str>, lt: Option<&str>| {
        mp_map(&[
            (mp_str("err_duration"), mp_f64_bits(dur)),
            (mp_str("first_err_time"), ft.map_or_else(mp_nil, mp_str)),
            (mp_str("last_err_time"), lt.map_or_else(mp_nil, mp_str)),
        ])
    };
    let ema_rmp = || {
        mp_map(&[
            (mp_str("num"), mp_f64_bits(f_one_five)),
            (mp_str("denom"), mp_f64_bits(f_half)),
            (mp_str("decay_duration"), mp_f64_bits(f_quarter)),
            (mp_str("last_sample_time"), mp_str(t1)),
            (mp_str("n_samples"), mp_u64(9)),
        ])
    };
    let cls_row_main = mp_map(&[
        (
            mp_str("meta"),
            mp_map(&[
                (
                    mp_str("universe"),
                    mp_array(&[
                        mp_map(&[
                            (mp_str("szDecimals"), mp_u64(3)),
                            (mp_str("name"), mp_str("BTC")),
                            (mp_str("marginTableId"), mp_u64(10)),
                            (mp_str("marginMode"), mp_str("normal")),
                        ]),
                        mp_map(&[
                            (mp_str("szDecimals"), mp_u64(1)),
                            (mp_str("name"), mp_str("ETH")),
                            (mp_str("marginTableId"), mp_u64(10)),
                            (mp_str("marginMode"), mp_str("strictIsolated")),
                        ]),
                    ]),
                ),
                (mp_str("pdi"), mp_u64(0)),
                (
                    mp_str("marginTableIdToMarginTable"),
                    mp_map(&[(
                        mp_u64(10),
                        mp_map(&[
                            (mp_str("description"), mp_str("tiered")),
                            (
                                mp_str("margin_tiers"),
                                mp_array(&[
                                    mp_map(&[
                                        (mp_str("lower_bound"), mp_u64(0)),
                                        (mp_str("max_leverage"), mp_u64(20)),
                                        (mp_str("maintenance_deduction"), mp_u64(0)),
                                    ]),
                                    mp_map(&[
                                        (mp_str("lower_bound"), mp_u64(1000)),
                                        (mp_str("max_leverage"), mp_u64(10)),
                                        (mp_str("maintenance_deduction"), mp_u64(50)),
                                    ]),
                                ]),
                            ),
                            (mp_str("collateral_token"), mp_u64(0)),
                        ]),
                    )]),
                ),
                (mp_str("collateralToken"), mp_u64(0)),
                (mp_str("collateralTokenName"), mp_str("USDC")),
            ]),
        ),
        (
            mp_str("user_states"),
            mp_map(&[
                (
                    mp_str("user_to_state"),
                    mp_array(&[mp_array(&[
                        mp_addr(&a1),
                        mp_map(&[
                            (mp_str("u"), mp_i64(-250)),
                            (
                                mp_str("p"),
                                mp_map(&[
                                    (
                                        mp_str("p"),
                                        mp_map(&[
                                            (
                                                mp_u64(0),
                                                mp_map(&[
                                                    (mp_str("s"), mp_i64(100)),
                                                    (mp_str("l"), mp_map(&[(mp_str("C"), mp_u64(25))])),
                                                    (mp_str("M"), mp_u64(10)),
                                                    (
                                                        mp_str("f"),
                                                        mp_map(&[
                                                            (mp_str("a"), mp_i64(-1)),
                                                            (mp_str("o"), mp_i64(2)),
                                                            (mp_str("c"), mp_i64(-3)),
                                                        ]),
                                                    ),
                                                    (mp_str("e"), mp_u64(5000)),
                                                ]),
                                            ),
                                            (
                                                mp_u64(1),
                                                mp_map(&[
                                                    (mp_str("s"), mp_i64(-50)),
                                                    (
                                                        mp_str("l"),
                                                        mp_map(&[(
                                                            mp_str("I"),
                                                            mp_map(&[
                                                                (mp_str("l"), mp_u64(5)),
                                                                (mp_str("u"), mp_i64(900)),
                                                            ]),
                                                        )]),
                                                    ),
                                                    (mp_str("M"), mp_u64(10)),
                                                    (
                                                        mp_str("f"),
                                                        mp_map(&[
                                                            (mp_str("a"), mp_i64(4)),
                                                            (mp_str("o"), mp_i64(5)),
                                                            (mp_str("c"), mp_i64(6)),
                                                        ]),
                                                    ),
                                                    (mp_str("e"), mp_u64(2000)),
                                                ]),
                                            ),
                                        ]),
                                    ),
                                    (mp_str("n"), mp_u64(2)),
                                ]),
                            ),
                            (
                                mp_str("D"),
                                mp_map(&[(
                                    mp_str(d1),
                                    mp_map(&[(mp_str("a"), mp_u64(3)), (mp_str("c"), mp_u64(4))]),
                                )]),
                            ),
                            (mp_str("l"), mp_str(t1)),
                            (mp_str("S"), mp_map(&[(mp_str("s"), mp_u64(5)), (mp_str("r"), mp_u64(6))])),
                            (mp_str("r"), mp_u64(7)),
                        ]),
                    ])]),
                ),
                (mp_str("users_with_positions"), mp_array(&[mp_addr(&a1)])),
                (mp_str("check_all_users_for_liquidatables"), mp_bool(true)),
                (mp_str("asset_to_oi_szi"), mp_map(&[(mp_u64(0), mp_i64(-15))])),
                (
                    mp_str("open_order_tracker"),
                    mp_map(&[(
                        mp_str("user_to_data"),
                        mp_array(&[mp_array(&[
                            mp_addr(&a1),
                            mp_map(&[
                                (mp_str("e"), mp_u64(80)),
                                (
                                    mp_str("a"),
                                    mp_array(&[mp_array(&[
                                        mp_u64(0),
                                        mp_map(&[
                                            (mp_str("n"), mp_array(&[mp_u64(10), mp_u64(20)])),
                                            (mp_str("s"), mp_array(&[mp_u64(30), mp_u64(40)])),
                                            (mp_str("P"), mp_i64(-5)),
                                            (mp_str("p"), mp_u64(6000)),
                                            (mp_str("l"), mp_u64(15)),
                                        ]),
                                    ])]),
                                ),
                            ]),
                        ])]),
                    )]),
                ),
                (mp_str("ar"), mp_array(&[mp_addr(&a2)])),
            ]),
        ),
        (
            mp_str("oracle"),
            mp_map(&[
                (
                    mp_str("pxs2"),
                    mp_array(&[mp_array(&[
                        mp_map(&[(mp_str("u"), mp_str(t1)), (mp_str("p"), mp_u64(100)), (mp_str("d"), mp_u64(101))]),
                        mp_map(&[(mp_str("u"), mp_str(t2)), (mp_str("p"), mp_u64(200)), (mp_str("d"), mp_u64(201))]),
                        mp_map(&[(mp_str("u"), mp_str(t1)), (mp_str("p"), mp_u64(300)), (mp_str("d"), mp_u64(301))]),
                    ])]),
                ),
                (mp_str("err_dur_guard"), err_guard_rmp(f_half, Some(t1), None)),
                (
                    mp_str("ror"),
                    mp_map(&[
                        (
                            mp_str("ktm"),
                            mp_map(&[
                                (
                                    mp_map(&[(mp_str("s"), mp_str("nativePx"))]),
                                    mp_map(&[
                                        (
                                            mp_str("v"),
                                            mp_map(&[(
                                                mp_addr(&a1),
                                                mp_map(&[(mp_str("t"), mp_str(t1)), (mp_str("v"), mp_u64(77))]),
                                            )]),
                                        ),
                                        (mp_str("m"), mp_u64(88)),
                                        (
                                            mp_str("b"),
                                            mp_map(&[
                                                (mp_str("last_bucket"), mp_u64(1)),
                                                (mp_str("bucket_millis"), mp_u64(1000)),
                                            ]),
                                        ),
                                    ]),
                                ),
                                (
                                    mp_map(&[(mp_str("p"), mp_array(&[mp_u64(2), mp_str("ExternalPerp")]))]),
                                    mp_map(&[
                                        (mp_str("v"), mp_map(&[])),
                                        (mp_str("m"), mp_nil()),
                                        (
                                            mp_str("b"),
                                            mp_map(&[
                                                (mp_str("last_bucket"), mp_u64(3)),
                                                (mp_str("bucket_millis"), mp_u64(2000)),
                                            ]),
                                        ),
                                    ]),
                                ),
                            ]),
                        ),
                        (mp_str("utl"), mp_map(&[(mp_addr(&a2), mp_str(t2))])),
                        (
                            mp_str("roc"),
                            mp_map(&[
                                (
                                    mp_str("d"),
                                    mp_map(&[
                                        (mp_str("m"), mp_str("a")),
                                        (mp_str("n"), mp_u64(5)),
                                        (mp_str("r"), mp_f64_bits(f_quarter)),
                                        (mp_str("k"), mp_bool(true)),
                                        (mp_str("c"), mp_bool(false)),
                                    ]),
                                ),
                                (
                                    mp_str("kto"),
                                    mp_map(&[(
                                        mp_map(&[(mp_str("s"), mp_str("usdtUsdcPx"))]),
                                        mp_map(&[
                                            (mp_str("m"), mp_str("d")),
                                            (mp_str("n"), mp_u64(9)),
                                            (mp_str("r"), mp_f64_bits(f_one_five)),
                                            (mp_str("k"), mp_bool(false)),
                                        ]),
                                    )]),
                                ),
                            ]),
                        ),
                        (
                            mp_str("pxdg"),
                            mp_map(&[(
                                mp_map(&[(mp_str("p"), mp_array(&[mp_u64(1), mp_str("Mark")]))]),
                                err_guard_rmp(f_quarter, None, Some(t2)),
                            )]),
                        ),
                    ]),
                ),
                (
                    mp_str("msoe"),
                    mp_map(&[
                        (mp_str("e"), mp_map(&[(mp_u64(0), ema_rmp())])),
                        (mp_str("g"), err_guard_rmp(f_one_five, Some(t1), Some(t2))),
                    ]),
                ),
                (mp_str("lmpe"), mp_map(&[(mp_u64(1), ema_rmp())])),
                (mp_str("psro"), mp_map(&[(mp_u64(0), mp_u64(55))])),
                (mp_str("pmpo"), mp_map(&[(mp_u64(0), mp_u64(66))])),
                (mp_str("pmep"), mp_map(&[(mp_u64(1), mp_u64(77))])),
                (
                    mp_str("mpcg"),
                    mp_map(&[(
                        mp_map(&[(mp_str("s"), mp_str("usdtUsdcPx"))]),
                        err_guard_rmp(f_half, None, None),
                    )]),
                ),
            ]),
        ),
        (mp_str("total_net_deposit"), mp_i64(-1000)),
        (mp_str("total_non_bridge_deposit"), mp_u64(2000)),
        (mp_str("perform_auto_deleveraging"), mp_bool(true)),
        (mp_str("adl_shortfall_remaining"), mp_u64(300)),
        (mp_str("bridge2_withdraw_fee"), mp_u64(100)),
        (
            mp_str("daily_exchange_scaled_and_raw_vlms"),
            mp_map(&[(mp_str(d1), mp_map(&[(mp_str("s"), mp_u64(11)), (mp_str("r"), mp_u64(22))]))]),
        ),
        (mp_str("halted_assets"), mp_array(&[mp_u64(4), mp_u64(9)])),
        (mp_str("override_max_signed_distances_from_oracle"), mp_map(&[(mp_u64(0), mp_f64_bits(f_half))])),
        (mp_str("max_withdraw_leverage"), mp_u64(10)),
        (mp_str("last_set_global_time"), mp_str(t1)),
        (mp_str("lnsgt"), mp_str(t2)),
        (mp_str("usdc_ntl_scale"), mp_array(&[mp_f64_bits(f_one_five), mp_u64(0)])),
        (mp_str("isolated_external"), mp_map(&[(mp_u64(1), mp_f64_bits(f_quarter))])),
        (mp_str("isolated_oracle"), mp_map(&[(mp_u64(2), mp_f64_bits(f_one_five))])),
        (
            mp_str("moh"),
            mp_map(&[(
                mp_str("Main"),
                mp_map(&[
                    (mp_str("asset_to_recent_oi"), mp_map(&[(mp_u64(0), mp_i64(-7))])),
                    (mp_str("override_max_oi_per_second"), mp_map(&[(mp_u64(1), mp_u64(88))])),
                    (
                        mp_str("reset_recent_oi_bucket_guard"),
                        mp_map(&[
                            (mp_str("last_bucket"), mp_u64(12)),
                            (mp_str("bucket_millis"), mp_u64(3000)),
                        ]),
                    ),
                    (mp_str("assets_at_open_interest_cap"), mp_array(&[mp_u64(3)])),
                ]),
            )]),
        ),
        (mp_str("znfn"), mp_u64(44)),
    ]);

    let cls_row_hip3 = mp_map(&[
        (
            mp_str("meta"),
            mp_map(&[
                (mp_str("universe"), mp_array(&[])),
                (mp_str("pdi"), mp_u64(1)),
                (mp_str("marginTableIdToMarginTable"), mp_map(&[])),
                (mp_str("collateralToken"), mp_u64(2)),
                (mp_str("collateralTokenName"), mp_str("USDH")),
            ]),
        ),
        (
            mp_str("user_states"),
            mp_map(&[
                (mp_str("user_to_state"), mp_array(&[])),
                (mp_str("users_with_positions"), mp_array(&[])),
                (mp_str("check_all_users_for_liquidatables"), mp_bool(false)),
                (mp_str("asset_to_oi_szi"), mp_map(&[])),
                (mp_str("open_order_tracker"), mp_map(&[(mp_str("user_to_data"), mp_array(&[]))])),
                (mp_str("ar"), mp_array(&[])),
            ]),
        ),
        (
            mp_str("oracle"),
            mp_map(&[
                (mp_str("pxs2"), mp_array(&[])),
                (mp_str("err_dur_guard"), err_guard_rmp(0, None, None)),
                (
                    mp_str("ror"),
                    mp_map(&[
                        (mp_str("ktm"), mp_map(&[])),
                        (mp_str("utl"), mp_map(&[])),
                        (
                            mp_str("roc"),
                            mp_map(&[
                                (
                                    mp_str("d"),
                                    mp_map(&[
                                        (mp_str("m"), mp_str("e")),
                                        (mp_str("n"), mp_u64(1)),
                                        (mp_str("r"), mp_f64_bits(0)),
                                        (mp_str("k"), mp_bool(false)),
                                        (mp_str("c"), mp_bool(false)),
                                    ]),
                                ),
                                (mp_str("kto"), mp_map(&[])),
                            ]),
                        ),
                        (mp_str("pxdg"), mp_map(&[])),
                    ]),
                ),
                (mp_str("msoe"), mp_map(&[(mp_str("e"), mp_map(&[])), (mp_str("g"), err_guard_rmp(0, None, None))])),
                (mp_str("lmpe"), mp_map(&[])),
                (mp_str("psro"), mp_map(&[])),
                (mp_str("pmpo"), mp_map(&[])),
                (mp_str("pmep"), mp_map(&[])),
                (mp_str("mpcg"), mp_map(&[])),
            ]),
        ),
        (mp_str("total_net_deposit"), mp_i64(500)),
        (mp_str("total_non_bridge_deposit"), mp_u64(0)),
        (mp_str("perform_auto_deleveraging"), mp_bool(false)),
        (mp_str("adl_shortfall_remaining"), mp_u64(0)),
        (mp_str("bridge2_withdraw_fee"), mp_u64(0)),
        (mp_str("daily_exchange_scaled_and_raw_vlms"), mp_map(&[])),
        (mp_str("halted_assets"), mp_array(&[])),
        (mp_str("override_max_signed_distances_from_oracle"), mp_map(&[])),
        (mp_str("max_withdraw_leverage"), mp_u64(5)),
        (mp_str("last_set_global_time"), mp_str(t2)),
        (mp_str("lnsgt"), mp_str(t1)),
        (mp_str("usdc_ntl_scale"), mp_array(&[mp_f64_bits(f_half), mp_u64(0)])),
        (mp_str("isolated_external"), mp_map(&[])),
        (mp_str("isolated_oracle"), mp_map(&[])),
        (
            mp_str("moh"),
            mp_map(&[(
                mp_str("Hip3"),
                mp_map(&[
                    (
                        mp_str("limits"),
                        mp_map(&[
                            (mp_str("total_oi_cap2"), mp_u64(101)),
                            (mp_str("oi_sz_cap_per_perp"), mp_u64(102)),
                            (mp_str("max_transfer_ntl2"), mp_u64(103)),
                            (mp_str("max_under_initial_margin_transfer_ntl2"), mp_u64(104)),
                            (mp_str("daily_px_range"), mp_u64(105)),
                            (mp_str("max_n_users_with_positions"), mp_u64(106)),
                        ]),
                    ),
                    (
                        mp_str("schema"),
                        mp_map(&[
                            (mp_str("name"), mp_str("dex1")),
                            (mp_str("full_name"), mp_str("Dex One")),
                            (mp_str("deployer"), mp_addr(&a1)),
                            (mp_str("oracle_updater"), mp_addr(&a2)),
                            (mp_str("fee_recipient"), mp_nil()),
                            (mp_str("asset_to_oi_cap"), mp_map(&[(mp_u64(7), mp_u64(700))])),
                            (
                                mp_str("sub_deployers"),
                                mp_map(&[
                                    (mp_str("registerAsset"), mp_array(&[mp_addr(&a3)])),
                                    (
                                        mp_map(&[(mp_str("hip3Star"), mp_str("order"))]),
                                        mp_array(&[mp_addr(&a4)]),
                                    ),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        mp_str("state"),
                        mp_map(&[
                            (mp_str("last_settlement_time"), mp_str(t1)),
                            (mp_str("deploy_time"), mp_str(t2)),
                            (mp_str("n_reserve_deployments_used"), mp_u64(3)),
                            (mp_str("disabled_state"), mp_str("ValidatorDisabled")),
                            (mp_str("m"), mp_bool(true)),
                        ]),
                    ),
                    (
                        mp_str("hip3_backstop_liquidator_state"),
                        mp_map(&[(
                            mp_str("user_to_deposit"),
                            mp_array(&[mp_array(&[mp_addr(&a2), mp_u64(999)])]),
                        )]),
                    ),
                    (
                        mp_str("ss"),
                        mp_map(&[
                            (
                                mp_str("as"),
                                mp_map(&[
                                    (mp_addr(&a1), mp_map(&[(mp_str("r"), mp_bool(true)), (mp_str("b"), mp_bool(false))])),
                                    (mp_addr(&a2), mp_nil()),
                                ]),
                            ),
                            (mp_str("mes"), mp_map(&[(mp_u64(4), mp_u64(40))])),
                        ]),
                    ),
                    (
                        mp_str("df"),
                        mp_array(&[mp_array(&[
                            mp_u64(9),
                            mp_map(&[
                                (
                                    mp_str("df"),
                                    mp_map(&[
                                        (mp_str("fs"), mp_f64_bits(f_quarter)),
                                        (mp_str("gm"), mp_str("blocked")),
                                    ]),
                                ),
                                (mp_str("lct"), mp_str(t1)),
                            ]),
                        ])]),
                    ),
                ]),
            )]),
        ),
        (mp_str("znfn"), mp_u64(55)),
    ]);
    let cls_rmp = mp_array(&[cls_row_main, cls_row_hip3]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    state.exchange.fields[1] = None;
    state.exchange.fields[2] = None;
    state.exchange.fields[8] = None;
    state.exchange.fields[10] = None;
    state.exchange.fields[32] = None;
    state.exchange.fields[39] = None;
    state.exchange.fields[41] = None;
    state.locus.fields[0] = Some(&ctx_rmp);
    state.locus.fields[1] = Some(&cls_rmp);
    state.locus.fields[2] = Some(&scl_rmp);
    state.locus.fields[3] = Some(&ftr_rmp);
    state.locus.fields[4] = Some(&empty_arr);
    state.locus.fields[5] = Some(&chn_rmp);
    state.locus.fields[6] = Some(&pdl_rmp);
    state.locus.fields[7] = Some(&empty_map);
    state.locus.fields[8] = Some(&blp_rmp);
    state.locus.fields[9] = Some(&qus_rmp);
    state.locus.fields[10] = Some(&empty_map);
    state.locus.fields[11] = Some(&empty_arr);
    state.locus.fields[12] = Some(&empty_map);
    state.locus.fields[13] = Some(&hcm_rmp);
    state.locus.fields[14] = Some(&pmu_rmp);
    state.locus.fields[15] = Some(&empty_msc);

    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();
    assert_eq!(named_report.missing_locus_children().count(), 0);
    // 32 base + 1 (Exchange slot 0 `locus`) = 33 present => 26 missing (the 18 extended Exchange slots were cleared).
    assert_eq!(named_report.missing_slots().count(), 26);
    assert!(named_report.slots().next().unwrap().capture.is_some());

    // --- 2. Materialize the EXACT SAME 16 Locus children in the #115 compact 0x42c8 Exchange image ---
    let mut image = vec![0u8; 0x42c8];

    // 0.0 ctx @ 0x0..0x79
    image[0..4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, 0x08, 4);
    write_word(&mut image, 0x10, 100);
    write_word(&mut image, 0x18, 2);
    write_word(&mut image, 0x20, 5);
    write_word(&mut image, 0x28, HEIGHT);
    write_word(&mut image, 0x30, 7);
    write_word(&mut image, 0x38, 11);
    write_word(&mut image, 0x40, 12);
    write_word(&mut image, 0x48, 13);
    write_word(&mut image, 0x50, 14);
    write_word(&mut image, 0x58, 15);
    write_time(&mut image, 0x60, t1);
    write_time(&mut image, 0x6c, t2);
    image[0x78] = 1;

    // 0.5 chn, 0.6 pdl, 0.9 qus, 0.13 hcm, 0.14 pmu
    write_word(&mut image, 0xb90, 42);
    image[0xb98] = 1;
    image[0xb99] = 1;
    image[0xb9a] = 3;
    write_addr_set(&mut image, 0xb78, &[a1, a2], &mut allocs, &next_id);

    // 0.3 ftr @ 0x7d8: referral_bucket_millis = 1000 @ +0x170
    write_word(&mut image, 0x7d8 + 0x170, 1000);

    // 0.8 blp @ 0x670: 5 nonzero limits m=1000 + uobc.t = epoch
    for off in [0xa8usize, 0xb8, 0xc8, 0xd8, 0xe8] {
        write_word(&mut image, 0x670 + off, 1000);
    }
    write_time(&mut image, 0x670 + 0x100, t_epoch);

    // 0.10 ctr @ 0xa78: two default BucketCounter.t = epoch clocks at +0x08 and +0x20
    write_time(&mut image, 0xa78 + 0x08, t_epoch);
    write_time(&mut image, 0xa78 + 0x20, t_epoch);

    // --- 0.2 scl @ 0x80..0x670 ---
    let sb = 0x80usize;
    let mb = sb + 0x10;
    // meta[0] spot_infos: Vec<0x20>
    let mut si = vec![0u8; 0x20];
    write_word(&mut si, 0, 1);
    write_word(&mut si, 8, 0);
    write_time(&mut si, 0x10, t1);
    let si_id = push_alloc(&mut allocs, si);
    write_vec(&mut image, mb, 1, si_id);

    // meta[1] token_infos: Vec<0x158>
    let mut ti = vec![0u8; 0x158];
    ti[0..4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut ti, 8, 999); // seeded_usdc
    ti[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
    write_addr_set(&mut ti, 0x18, &[a4], &mut allocs, &next_id); // frozen_users
    write_str(&mut ti, 0x30, "HYPE", &mut allocs, &next_id);
    ti[0x48] = 2;
    ti[0x49] = 8;
    let mut spots_buf = vec![0u8; 16];
    write_word(&mut spots_buf, 0, 10);
    write_word(&mut spots_buf, 8, 20);
    let spots_id = push_alloc(&mut allocs, spots_buf);
    write_vec(&mut ti, 0x50, 2, spots_id);
    write_str(&mut ti, 0x68, "Hyperliquid", &mut allocs, &next_id); // full_name
    // annotation @ +0x80..+0xf0
    write_str(&mut ti, 0x80, "l1", &mut allocs, &next_id);
    write_str(&mut ti, 0x80 + 0x18, "native", &mut allocs, &next_id);
    let mut kw_vec = vec![0u8; 2 * 0x18];
    write_str(&mut kw_vec, 0, "dex", &mut allocs, &next_id);
    write_str(&mut kw_vec, 0x18, "l1", &mut allocs, &next_id);
    let kw_id = push_alloc(&mut allocs, kw_vec);
    write_vec(&mut ti, 0x80 + 0x30, 2, kw_id);
    write_str(&mut ti, 0x80 + 0x48, "HYPE Token", &mut allocs, &next_id);
    write_time(&mut ti, 0x80 + 0x60, t2);
    write_word(&mut ti, 0xf0, 500); // deploy_gas_wei
    write_word(&mut ti, 0xf8, 0); // deploy_gas_token
    write_addr_set(&mut ti, 0x100, &[a3], &mut allocs, &next_id); // non_circulating_users
    write_word(&mut ti, 0x118, 50); // deployer_trading_fee_share
    write_time(&mut ti, 0x120, t1); // deploy_time
    ti[0x12c] = 1; // evm_contract = Some
    ti[0x12d..0x12d + 20].copy_from_slice(&a2);
    ti[0x12d + 0x14] = (-2i8) as u8;
    ti[0x142] = 1; // deployer = Some(a1)
    ti[0x143..0x143 + 20].copy_from_slice(&a1);
    let ti_id = push_alloc(&mut allocs, ti);
    write_vec(&mut image, mb + 0x18, 1, ti_id);

    // meta[2] token_id_to_token @ +0x268 (stride 0x18, key 16, val +0x10)
    let mut tid_row = vec![0u8; 0x18];
    tid_row[..16].copy_from_slice(&tok_id);
    write_word(&mut tid_row, 0x10, 1);
    let tid_id = push_alloc(&mut allocs, tid_row);
    write_ring_header(&mut image, mb + 0x268, 1, tid_id, 0, 1);

    // meta[3] canonical_tokens2 @ +0x30
    let mut ct_buf = vec![0u8; 16];
    write_word(&mut ct_buf, 0, 0);
    write_word(&mut ct_buf, 8, 1);
    let ct_id = push_alloc(&mut allocs, ct_buf);
    write_vec(&mut image, mb + 0x30, 2, ct_id);

    // meta[4] allow_duplicate_token_names @ +0x358
    image[mb + 0x358] = 1;

    // meta[5] token_to_approx_usdc_pxs @ +0x288 (stride 0x10)
    let mut px_row = vec![0u8; 0x10];
    write_word(&mut px_row, 0, 1);
    write_word(&mut px_row, 8, 1234);
    let px_id = push_alloc(&mut allocs, px_row);
    write_ring_header(&mut image, mb + 0x288, 1, px_id, 0, 1);

    // meta[6] liquid_base_tokens @ +0x328
    write_u64_set(&mut image, mb + 0x328, &[1, 5], &mut allocs, &next_id);

    // meta[7] token_name_to_canonical_deployer @ +0x2a8 (stride 0x30)
    let mut tnd_row = vec![0u8; 0x30];
    write_str(&mut tnd_row, 0, "HYPE", &mut allocs, &next_id);
    tnd_row[0x18..0x18 + 20].copy_from_slice(&a1);
    let tnd_id = push_alloc(&mut allocs, tnd_row);
    write_ring_header(&mut image, mb + 0x2a8, 1, tnd_id, 0, 1);

    // meta[8] token_to_first_time_enabled_as_quote @ +0x2c8 (stride 0x18)
    let mut ftq_row = vec![0u8; 0x18];
    write_word(&mut ftq_row, 0, 0);
    write_time(&mut ftq_row, 8, t1);
    let ftq_id = push_alloc(&mut allocs, ftq_row);
    write_ring_header(&mut image, mb + 0x2c8, 1, ftq_id, 0, 1);

    // meta[9] liquid_quote_tokens @ +0x340
    write_u64_set(&mut image, mb + 0x340, &[0], &mut allocs, &next_id);

    // meta[10] quote_token_to_status @ +0x2e8 (stride 0x10)
    let mut qs_rows = vec![0u8; 2 * 0x10];
    write_word(&mut qs_rows, 0, 0);
    qs_rows[8] = 0; // Enabled
    write_word(&mut qs_rows, 0x10, 2);
    qs_rows[0x18] = 1; // Disabled
    let qs_id = push_alloc(&mut allocs, qs_rows);
    write_ring_header(&mut image, mb + 0x2e8, 2, qs_id, 0, 2);

    // meta[11] outr @ +0x48..+0x220
    let ob = mb + 0x48;
    for (off, v) in [
        (0x160, 1),
        (0x168, 2),
        (0x170, f_half),
        (0x178, 3),
        (0x180, 4),
        (0x188, 5),
        (0x190, 6),
        (0x198, 7),
        (0x1a0, 8),
        (0x1a8, 9),
        (0x1b0, 10),
    ] {
        write_word(&mut image, ob + off, v);
    }
    image[ob + 0x1d0] = 1;
    image[ob + 0x1d1] = 0;
    image[ob + 0x1d2] = 1;
    // outr[14] tem.ntt @ +0x120 (stride 0x98, key 24, val +0x18 of 0x80 B)
    let mut ntt_rows = vec![0u8; 3 * 0x98];
    // Row 0: "t_a" -> StandaloneOutcome(["yes", "no"]), "bin", "desc-a", {"k1": dateTime(0), "k2": uDecimal(6)}
    write_str(&mut ntt_rows, 0, "t_a", &mut allocs, &next_id);
    write_str(&mut ntt_rows, 0x18, "bin", &mut allocs, &next_id);
    write_str(&mut ntt_rows, 0x30, "desc-a", &mut allocs, &next_id);
    let mut kw_a = vec![0u8; 2 * 0x20];
    write_str(&mut kw_a, 0, "k1", &mut allocs, &next_id);
    kw_a[0x18] = 0;
    write_str(&mut kw_a, 0x20, "k2", &mut allocs, &next_id);
    kw_a[0x38] = 6;
    let kwa_id = push_alloc(&mut allocs, kw_a);
    write_ring_header(&mut ntt_rows, 0x48, 2, kwa_id, 0, 2);
    write_str(&mut ntt_rows, 0x68, "yes", &mut allocs, &next_id);
    write_str(&mut ntt_rows, 0x80, "no", &mut allocs, &next_id);
    // Row 1: "t_b" -> Question (niche_none), "q", "desc-b", {}
    let r1 = 0x98;
    write_str(&mut ntt_rows, r1, "t_b", &mut allocs, &next_id);
    write_str(&mut ntt_rows, r1 + 0x18, "q", &mut allocs, &next_id);
    write_str(&mut ntt_rows, r1 + 0x30, "desc-b", &mut allocs, &next_id);
    write_word(&mut ntt_rows, r1 + 0x68, niche_none);
    // Row 2: "t_c" -> QuestionOutcome("t_b") (niche_none + 1, String at +8), "qo", "desc-c", {"k3": hlPerp(4)}
    let r2 = 2 * 0x98;
    write_str(&mut ntt_rows, r2, "t_c", &mut allocs, &next_id);
    write_str(&mut ntt_rows, r2 + 0x18, "qo", &mut allocs, &next_id);
    write_str(&mut ntt_rows, r2 + 0x30, "desc-c", &mut allocs, &next_id);
    let mut kw_c = vec![0u8; 0x20];
    write_str(&mut kw_c, 0, "k3", &mut allocs, &next_id);
    kw_c[0x18] = 4;
    let kwc_id = push_alloc(&mut allocs, kw_c);
    write_ring_header(&mut ntt_rows, r2 + 0x48, 1, kwc_id, 0, 1);
    write_word(&mut ntt_rows, r2 + 0x68, niche_none + 1);
    write_str(&mut ntt_rows, r2 + 0x70, "t_b", &mut allocs, &next_id);
    let ntt_id = push_alloc(&mut allocs, ntt_rows);
    write_ring_header(&mut image, ob + 0x120, 3, ntt_id, 0, 3);
    // outr[15] dts @ +0x140 (stride 0x68, key 20, val +0x18 of 0x50 B)
    let mut dts_row = vec![0u8; 0x68];
    dts_row[..20].copy_from_slice(&a1);
    write_str(&mut dts_row, 0x18, "venue1", &mut allocs, &next_id);
    let mut sd_rows = vec![0u8; 2 * 0x20];
    sd_rows[0] = 0; // RegisterAndAssociateNamedOutcomeFromTemplate
    write_addr_set(&mut sd_rows, 8, &[a2], &mut allocs, &next_id);
    sd_rows[0x20] = 4; // SettleQuestion
    write_addr_set(&mut sd_rows, 0x28, &[a3], &mut allocs, &next_id);
    let sd_id = push_alloc(&mut allocs, sd_rows);
    write_ring_header(&mut dts_row, 0x18 + 0x18, 2, sd_id, 0, 2);
    write_word(&mut dts_row, 0x18 + 0x38, 2);
    write_time(&mut dts_row, 0x18 + 0x40, t1);
    dts_row[0x18 + 0x4c] = 1;
    let dts_id = push_alloc(&mut allocs, dts_row);
    write_ring_header(&mut image, ob + 0x140, 1, dts_id, 0, 1);
    // outr[16] utd @ +0x1b8
    write_u64_set(&mut image, ob + 0x1b8, &[77], &mut allocs, &next_id);
    // outr[17] tto @ +0x0, outr[18] otq @ +0x48 (stride 0x18, key +8, val +0x10)
    let mut tto_row = vec![0u8; 0x18];
    write_word(&mut tto_row, 8, 11);
    write_word(&mut tto_row, 0x10, 22);
    let tto_id = push_alloc(&mut allocs, tto_row);
    write_dense_table(&mut image, ob, 1, tto_id, 1);
    let mut otq_row = vec![0u8; 0x18];
    write_word(&mut otq_row, 8, 33);
    write_word(&mut otq_row, 0x10, 44);
    let otq_id = push_alloc(&mut allocs, otq_row);
    write_dense_table(&mut image, ob + 0x48, 1, otq_id, 1);
    // outr[19] ots @ +0x90 (stride 0xa0, val +0..+0x90, key +0x98)
    let mut ots_row = vec![0u8; 0xa0];
    write_str(&mut ots_row, 0, "Y", &mut allocs, &next_id);
    write_word(&mut ots_row, 0x18, 1);
    write_str(&mut ots_row, 0x20, "N", &mut allocs, &next_id);
    write_word(&mut ots_row, 0x38, 2);
    write_str(&mut ots_row, 0x40, "out1", &mut allocs, &next_id);
    write_str(&mut ots_row, 0x58, "d1", &mut allocs, &next_id);
    write_word(&mut ots_row, 0x70, f_quarter);
    ots_row[0x78] = 1;
    ots_row[0x79..0x79 + 20].copy_from_slice(&a1);
    write_word(&mut ots_row, 0x98, 55);
    let ots_id = push_alloc(&mut allocs, ots_row);
    write_dense_table(&mut image, ob + 0x90, 1, ots_id, 1);
    // outr[20] qts @ +0xd8 (stride 0x78, val +0..+0x68, key +0x70)
    let mut qts_row = vec![0u8; 0x78];
    write_str(&mut qts_row, 0, "q1", &mut allocs, &next_id);
    write_str(&mut qts_row, 0x18, "qd1", &mut allocs, &next_id);
    write_word(&mut qts_row, 0x30, 9);
    write_u64_set(&mut qts_row, 0x38, &[1], &mut allocs, &next_id);
    write_u64_set(&mut qts_row, 0x50, &[2], &mut allocs, &next_id);
    write_word(&mut qts_row, 0x70, 66);
    let qts_id = push_alloc(&mut allocs, qts_row);
    write_dense_table(&mut image, ob + 0xd8, 1, qts_id, 1);

    // meta[12] ta2 @ +0x308 (stride 0xa8, key 8, val +8 of 0xa0 B)
    let mut ta2_row = vec![0u8; 0xa8];
    write_word(&mut ta2_row, 0, 1);
    let mut wo_row = vec![0u8; 0x10];
    write_day(&mut wo_row, 0, d1);
    write_word(&mut wo_row, 8, 300);
    let wo_id = push_alloc(&mut allocs, wo_row);
    write_ring_header(&mut ta2_row, 8, 1, wo_id, 0, 1);
    let mut hist_row = vec![0u8; 0x28];
    write_day(&mut hist_row, 0, d2);
    write_word(&mut hist_row, 8, 10);
    write_word(&mut hist_row, 0x10, f_one_five);
    write_word(&mut hist_row, 0x18, 20);
    hist_row[0x20] = 1;
    let hist_id = push_alloc(&mut allocs, hist_row);
    write_ring_header(&mut ta2_row, 8 + 0x20, 1, hist_id, 0, 1);
    write_word(&mut ta2_row, 8 + 0x40, 1000);
    ta2_row[8 + 0x48..8 + 0x5c].copy_from_slice(&a1);
    ta2_row[8 + 0x5c..8 + 0x70].copy_from_slice(&a2);
    ta2_row[8 + 0x70..8 + 0x84].copy_from_slice(&a3);
    ta2_row[8 + 0x84..8 + 0x98].copy_from_slice(&a4);
    ta2_row[8 + 0x98] = 1;
    let ta2_id = push_alloc(&mut allocs, ta2_row);
    write_ring_header(&mut image, mb + 0x308, 1, ta2_id, 0, 1);

    // meta[13] dtl @ +0x220 (stride 0x38, val +0 String, key +0x20 Address)
    let mut dtl_row = vec![0u8; 0x38];
    write_str(&mut dtl_row, 0, "label1", &mut allocs, &next_id);
    dtl_row[0x20..0x20 + 20].copy_from_slice(&a1);
    let dtl_id = push_alloc(&mut allocs, dtl_row);
    write_dense_table(&mut image, mb + 0x220, 1, dtl_id, 1);

    // scl[1] user_states @ +0x370 (stride 0x70, val +0..+0x50, key +0x58 Address)
    let mut sus_row = vec![0u8; 0x70];
    let mut bal_row = vec![0u8; 0x20];
    write_word(&mut bal_row, 0, 1);
    write_word(&mut bal_row, 8, 500);
    write_word(&mut bal_row, 0x10, 100);
    write_word(&mut bal_row, 0x18, 400);
    let bal_id = push_alloc(&mut allocs, bal_row);
    write_ring_header(&mut sus_row, 0, 1, bal_id, 0, 1);
    let mut ud_row = vec![0u8; 0x18];
    write_day(&mut ud_row, 0, d1);
    write_word(&mut ud_row, 8, 7);
    write_word(&mut ud_row, 0x10, 8);
    let ud_id = push_alloc(&mut allocs, ud_row);
    write_ring_header(&mut sus_row, 0x20, 1, ud_id, 0, 1);
    write_word(&mut sus_row, 0x40, 9);
    write_word(&mut sus_row, 0x48, 10);
    sus_row[0x58..0x58 + 20].copy_from_slice(&a1);
    let sus_id = push_alloc(&mut allocs, sus_row);
    write_dense_table(&mut image, sb + 0x370, 1, sus_id, 1);

    // scl[2] daily_exchange_scaled_and_raw_vlms @ +0x4d0
    let mut dev_row = vec![0u8; 0x18];
    write_day(&mut dev_row, 0, d1);
    write_word(&mut dev_row, 8, 111);
    write_word(&mut dev_row, 0x10, 222);
    let dev_id = push_alloc(&mut allocs, dev_row);
    write_ring_header(&mut image, sb + 0x4d0, 1, dev_id, 0, 1);

    // scl[3] token_to_genesis @ +0x4f0 (stride 0x60)
    let mut gen_row = vec![0u8; 0x60];
    write_word(&mut gen_row, 0, 1);
    let mut gub_row = vec![0u8; 0x20];
    gub_row[..20].copy_from_slice(&a1);
    write_word(&mut gub_row, 0x18, 777);
    let gub_id = push_alloc(&mut allocs, gub_row);
    write_ring_header(&mut gen_row, 8, 1, gub_id, 0, 1);
    let mut geb_row = vec![0u8; 0x10];
    write_word(&mut geb_row, 0, 0);
    write_word(&mut geb_row, 8, 888);
    let geb_id = push_alloc(&mut allocs, geb_row);
    write_ring_header(&mut gen_row, 8 + 0x20, 1, geb_id, 0, 1);
    write_addr_set(&mut gen_row, 8 + 0x40, &[a4], &mut allocs, &next_id);
    let gen_id = push_alloc(&mut allocs, gen_row);
    write_ring_header(&mut image, sb + 0x4f0, 1, gen_id, 0, 1);

    // scl[4] token_to_max_supply @ +0x510, scl[5] token_fees_collected @ +0x530
    let mut ms_row = vec![0u8; 0x10];
    write_word(&mut ms_row, 0, 1);
    write_word(&mut ms_row, 8, 1_000_000);
    let ms_id = push_alloc(&mut allocs, ms_row);
    write_ring_header(&mut image, sb + 0x510, 1, ms_id, 0, 1);
    let mut fc_row = vec![0u8; 0x10];
    write_word(&mut fc_row, 0, 0);
    write_word(&mut fc_row, 8, 55);
    let fc_id = push_alloc(&mut allocs, fc_row);
    write_ring_header(&mut image, sb + 0x530, 1, fc_id, 0, 1);

    // scl[6] native_token @ +0x0
    image[sb..sb + 4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, sb + 8, 1);

    // scl[7] spot_dusting_opted_out_users @ +0x5c8
    write_addr_set(&mut image, sb + 0x5c8, &[a2], &mut allocs, &next_id);

    // scl[8] evm_transfer_escrows @ +0x550 (stride 0x38)
    let mut esc_in = vec![0u8; 0x10];
    write_word(&mut esc_in, 0, 1);
    write_word(&mut esc_in, 8, 333);
    let esc_in_id = push_alloc(&mut allocs, esc_in);
    let mut esc_row = vec![0u8; 0x38];
    esc_row[..20].copy_from_slice(&a1);
    write_ring_header(&mut esc_row, 0x18, 1, esc_in_id, 0, 1);
    let esc_id = push_alloc(&mut allocs, esc_row);
    write_ring_header(&mut image, sb + 0x550, 1, esc_id, 0, 1);

    // scl[9] eec @ +0x5b0
    write_word(&mut image, sb + 0x5b0, 4);
    write_time(&mut image, sb + 0x5b8, t2);

    // scl[10] eebl @ +0x5e0 (+0 = m, +8 = n)
    write_word(&mut image, sb + 0x5e0, 5000);
    write_word(&mut image, sb + 0x5e8, 5);

    // scl[11] token_to_pending_evm_contract @ +0x570 (stride 0x20)
    let mut pec_row = vec![0u8; 0x20];
    write_word(&mut pec_row, 0, 2);
    pec_row[8..8 + 20].copy_from_slice(&a3);
    pec_row[8 + 0x14] = 4;
    let pec_id = push_alloc(&mut allocs, pec_row);
    write_ring_header(&mut image, sb + 0x570, 1, pec_id, 0, 1);

    // scl[12] pmr @ +0x590 (stride 0x30)
    let mut pmr_row = vec![0u8; 0x30];
    pmr_row[..20].copy_from_slice(&a1);
    write_u64_set(&mut pmr_row, 0x18, &[3, 9], &mut allocs, &next_id);
    let pmr_id = push_alloc(&mut allocs, pmr_row);
    write_ring_header(&mut image, sb + 0x590, 1, pmr_id, 0, 1);

    // scl[13] soh @ +0x3b8..+0x4d0
    let soh_b = sb + 0x3b8;
    let mut sots_row = vec![0u8; 0xc0];
    write_str(&mut sots_row, 0, "A", &mut allocs, &next_id);
    write_word(&mut sots_row, 0x18, 10);
    write_str(&mut sots_row, 0x20, "B", &mut allocs, &next_id);
    write_word(&mut sots_row, 0x38, 11);
    write_str(&mut sots_row, 0x40, "so1", &mut allocs, &next_id);
    write_str(&mut sots_row, 0x58, "sd1", &mut allocs, &next_id);
    write_word(&mut sots_row, 0x70, f_half);
    sots_row[0x78] = 0; // deployer = None
    write_str(&mut sots_row, 0x90, "settled", &mut allocs, &next_id);
    write_word(&mut sots_row, 0xa8, f_one_five);
    write_word(&mut sots_row, 0xb8, 7);
    let sots_id = push_alloc(&mut allocs, sots_row);
    write_dense_table(&mut image, soh_b, 1, sots_id, 1);
    let mut sotq_row = vec![0u8; 0x18];
    write_word(&mut sotq_row, 8, 7);
    write_word(&mut sotq_row, 0x10, 8);
    let sotq_id = push_alloc(&mut allocs, sotq_row);
    write_dense_table(&mut image, soh_b + 0x48, 1, sotq_id, 1);
    let mut sqts_row = vec![0u8; 0x60];
    write_str(&mut sqts_row, 0, "sq1", &mut allocs, &next_id);
    write_str(&mut sqts_row, 0x18, "sqd1", &mut allocs, &next_id);
    write_word(&mut sqts_row, 0x30, 12);
    write_u64_set(&mut sqts_row, 0x38, &[7], &mut allocs, &next_id);
    write_word(&mut sqts_row, 0x58, 8);
    let sqts_id = push_alloc(&mut allocs, sqts_row);
    write_dense_table(&mut image, soh_b + 0x90, 1, sqts_id, 1);
    let mut sqp_buf = vec![0u8; 16];
    write_word(&mut sqp_buf, 0, 101);
    write_word(&mut sqp_buf, 8, 102);
    let sqp_id = push_alloc(&mut allocs, sqp_buf);
    write_ring_header(&mut image, soh_b + 0xd8, 2, sqp_id, 0, 2);
    let mut sqpq_buf = vec![0u8; 8];
    write_word(&mut sqpq_buf, 0, 201);
    let sqpq_id = push_alloc(&mut allocs, sqpq_buf);
    write_ring_header(&mut image, soh_b + 0xf8, 1, sqpq_id, 0, 1);

    // --- 0.1 cls @ 0x7c0 (Vec<0x510>, 2 rows: Row 0 = Main, Row 1 = Hip3) ---
    let mut cls_rows = vec![0u8; 2 * 0x510];
    // Row 0 (Main)
    {
        let r = &mut cls_rows[0..0x510];
        // [0] meta @ +0..+0x60
        let mut univ = vec![0u8; 2 * 0x20];
        write_str(&mut univ, 0, "BTC", &mut allocs, &next_id);
        univ[0x18..0x1c].copy_from_slice(&10u32.to_le_bytes());
        univ[0x1c] = 0; // Normal
        univ[0x1d] = 3;
        write_str(&mut univ, 0x20, "ETH", &mut allocs, &next_id);
        univ[0x38..0x3c].copy_from_slice(&10u32.to_le_bytes());
        univ[0x3c] = 2; // StrictIsolated
        univ[0x3d] = 1;
        let univ_id = push_alloc(&mut allocs, univ);
        write_vec(r, 0, 2, univ_id);
        write_str(r, 0x18, "USDC", &mut allocs, &next_id);
        // margin_tables @ +0x30 (stride 0x48, key 4, val +8 of 0x40 B)
        let mut mt_row = vec![0u8; 0x48];
        mt_row[..4].copy_from_slice(&10u32.to_le_bytes());
        write_str(&mut mt_row, 8, "tiered", &mut allocs, &next_id);
        let mut tiers_buf = vec![0u8; 2 * 0x28];
        // tier 0: lower=0, upper=Some(1000), maint=0, max_lev=20
        write_word(&mut tiers_buf, 0, 0);
        tiers_buf[8..12].copy_from_slice(&1u32.to_le_bytes());
        write_word(&mut tiers_buf, 16, 1000);
        write_word(&mut tiers_buf, 24, 0);
        tiers_buf[32] = 20;
        // tier 1: lower=1000, upper=None, maint=50, max_lev=10
        write_word(&mut tiers_buf, 0x28, 1000);
        tiers_buf[0x28 + 8..0x28 + 12].copy_from_slice(&0u32.to_le_bytes());
        write_word(&mut tiers_buf, 0x28 + 24, 50);
        tiers_buf[0x28 + 32] = 10;
        let tiers_id = push_alloc(&mut allocs, tiers_buf);
        write_ring_header(&mut mt_row, 8 + 0x18, 2, tiers_id, 0, 2);
        write_word(&mut mt_row, 8 + 0x38, 0);
        let mt_id = push_alloc(&mut allocs, mt_row);
        write_ring_header(r, 0x30, 1, mt_id, 0, 1);
        write_word(r, 0x50, 0); // pdi
        write_word(r, 0x58, 0); // collateral_token

        // [1] user_states @ +0x60..+0x148
        let us = &mut r[0x60..0x148];
        let mut us_row = vec![0u8; 0x98];
        let mut pos_rows = vec![0u8; 2 * 0x48];
        // pos 0: Cross(25)
        write_word(&mut pos_rows, 0, 0);
        pos_rows[8..12].copy_from_slice(&0u32.to_le_bytes());
        pos_rows[12..16].copy_from_slice(&25u32.to_le_bytes());
        write_word(&mut pos_rows, 8 + 0x10, 100);
        write_word(&mut pos_rows, 8 + 0x18, (-1i64) as u64);
        write_word(&mut pos_rows, 8 + 0x20, 2);
        write_word(&mut pos_rows, 8 + 0x28, (-3i64) as u64);
        write_word(&mut pos_rows, 8 + 0x30, 5000);
        pos_rows[8 + 0x38..8 + 0x3c].copy_from_slice(&10u32.to_le_bytes());
        // pos 1: Isolated(5, 900)
        write_word(&mut pos_rows, 0x48, 1);
        pos_rows[0x48 + 8..0x48 + 12].copy_from_slice(&1u32.to_le_bytes());
        pos_rows[0x48 + 12..0x48 + 16].copy_from_slice(&5u32.to_le_bytes());
        write_word(&mut pos_rows, 0x48 + 16, 900);
        write_word(&mut pos_rows, 0x48 + 8 + 0x10, (-50i64) as u64);
        write_word(&mut pos_rows, 0x48 + 8 + 0x18, 4);
        write_word(&mut pos_rows, 0x48 + 8 + 0x20, 5);
        write_word(&mut pos_rows, 0x48 + 8 + 0x28, 6);
        write_word(&mut pos_rows, 0x48 + 8 + 0x30, 2000);
        pos_rows[0x48 + 8 + 0x38..0x48 + 8 + 0x3c].copy_from_slice(&10u32.to_le_bytes());
        let pos_id = push_alloc(&mut allocs, pos_rows);
        write_ring_header(&mut us_row, 0, 2, pos_id, 0, 2);
        write_word(&mut us_row, 0x20, 2); // open
        let mut usd_row = vec![0u8; 0x18];
        write_day(&mut usd_row, 0, d1);
        write_word(&mut usd_row, 8, 3);
        write_word(&mut usd_row, 0x10, 4);
        let usd_id = push_alloc(&mut allocs, usd_row);
        write_ring_header(&mut us_row, 0x28, 1, usd_id, 0, 1);
        write_word(&mut us_row, 0x48, (-250i64) as u64);
        write_word(&mut us_row, 0x50, 5);
        write_word(&mut us_row, 0x58, 6);
        write_word(&mut us_row, 0x60, 7);
        write_time(&mut us_row, 0x68, t1);
        us_row[0x80..0x80 + 20].copy_from_slice(&a1);
        let us_id = push_alloc(&mut allocs, us_row);
        write_dense_table(us, 0, 1, us_id, 1);
        // open_order_tracker @ +0x48 (stride 0x70, val +0..+0x50, key +0x58 Address)
        let mut uo_row = vec![0u8; 0x70];
        let mut ao_row = vec![0u8; 0x48];
        write_word(&mut ao_row, 0, 6000); // price
        write_word(&mut ao_row, 8, 10); // notionals[0]
        write_word(&mut ao_row, 0x10, 20); // notionals[1]
        write_word(&mut ao_row, 0x18, 30); // sizes[0]
        write_word(&mut ao_row, 0x20, 40); // sizes[1]
        write_word(&mut ao_row, 0x28, (-5i64) as u64); // position
        ao_row[0x30..0x34].copy_from_slice(&15u32.to_le_bytes()); // leverage
        write_word(&mut ao_row, 0x40, 0); // key asset=0
        let ao_id = push_alloc(&mut allocs, ao_row);
        write_dense_table(&mut uo_row, 0, 1, ao_id, 1);
        write_word(&mut uo_row, 0x48, 80); // e
        uo_row[0x58..0x58 + 20].copy_from_slice(&a1);
        let uo_id = push_alloc(&mut allocs, uo_row);
        write_dense_table(us, 0x48, 1, uo_id, 1);
        // asset_to_oi_szi @ +0x90
        let mut oi_row = vec![0u8; 0x10];
        write_word(&mut oi_row, 0, 0);
        write_word(&mut oi_row, 8, (-15i64) as u64);
        let oi_id = push_alloc(&mut allocs, oi_row);
        write_ring_header(us, 0x90, 1, oi_id, 0, 1);
        write_addr_set(us, 0xb0, &[a1], &mut allocs, &next_id);
        write_addr_set(us, 0xc8, &[a2], &mut allocs, &next_id);
        us[0xe0] = 1;

        // [2] oracle @ +0x148..+0x2f8
        let orc = &mut r[0x148..0x2f8];
        let mut tri = vec![0u8; 0x60];
        for (i, (px, dpx, tm)) in [(100u64, 101u64, t1), (200, 201, t2), (300, 301, t1)].into_iter().enumerate() {
            let off = i * 0x20;
            write_word(&mut tri, off, px);
            write_word(&mut tri, off + 8, dpx);
            write_time(&mut tri, off + 0x10, tm);
        }
        let tri_id = push_alloc(&mut allocs, tri);
        write_vec(orc, 0, 1, tri_id);
        // err_dur_guard @ +0x190
        write_word(orc, 0x190, f_half);
        write_time(orc, 0x198, t1);
        // ror @ +0x18..+0xb0
        let ror = &mut orc[0x18..0xb0];
        let mut ktm = vec![0u8; 2 * 0x48];
        // key 0: Special(NativePx=1)
        ktm[0] = 0;
        ktm[1] = 1;
        let mut med_v = vec![0u8; 0x30];
        med_v[..20].copy_from_slice(&a1);
        write_word(&mut med_v, 0x18, 77);
        write_time(&mut med_v, 0x20, t1);
        let med_v_id = push_alloc(&mut allocs, med_v);
        write_ring_header(&mut ktm, 0x10, 1, med_v_id, 0, 1);
        write_word(&mut ktm, 0x10 + 0x20, 1000); // bucket_millis
        write_word(&mut ktm, 0x10 + 0x28, 1); // last_bucket
        write_word(&mut ktm, 0x10 + 0x30, 88); // median = Some(88)
        // key 1: Perp(2, ExternalPerp=2)
        ktm[0x48] = 1;
        ktm[0x48 + 1] = 2;
        write_word(&mut ktm, 0x48 + 8, 2);
        write_word(&mut ktm, 0x48 + 0x10 + 0x20, 2000);
        write_word(&mut ktm, 0x48 + 0x10 + 0x28, 3);
        write_word(&mut ktm, 0x48 + 0x10 + 0x30, 0); // median = None
        let ktm_id = push_alloc(&mut allocs, ktm);
        write_ring_header(ror, 0, 2, ktm_id, 0, 2);
        let mut utl = vec![0u8; 0x20];
        utl[..20].copy_from_slice(&a2);
        write_time(&mut utl, 0x14, t2);
        let utl_id = push_alloc(&mut allocs, utl);
        write_ring_header(ror, 0x20, 1, utl_id, 0, 1);
        // roc @ +0x40..+0x78
        let mut kto = vec![0u8; 0x38];
        kto[0] = 0;
        kto[1] = 0; // Special(UsdtUsdcPx=0)
        kto[0x10..0x14].copy_from_slice(&1u32.to_le_bytes()); // n = Some(9)
        write_word(&mut kto, 0x18, 9);
        kto[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // r = Some(f_one_five)
        write_word(&mut kto, 0x28, f_one_five);
        kto[0x30] = 0; // k = Some(false)
        kto[0x31] = 2; // c = None
        kto[0x32] = 2; // mode = Some(Disable=2)
        let kto_id = push_alloc(&mut allocs, kto);
        write_ring_header(ror, 0x40, 1, kto_id, 0, 1);
        write_word(ror, 0x60, 5); // default.n
        write_word(ror, 0x68, f_quarter); // default.r
        ror[0x70] = 1; // default.mode = Auto(1)
        ror[0x71] = 1; // default.k = true
        ror[0x72] = 0; // default.c = false
        // pxdg @ +0x78
        let mut pxdg = vec![0u8; 0x30];
        pxdg[0] = 1;
        pxdg[1] = 1; // Perp(1, Mark=1)
        write_word(&mut pxdg, 8, 1);
        write_word(&mut pxdg, 0x10, f_quarter);
        write_time(&mut pxdg, 0x10 + 0x14, t2);
        let pxdg_id = push_alloc(&mut allocs, pxdg);
        write_ring_header(ror, 0x78, 1, pxdg_id, 0, 1);
        // msoe @ +0xb0..+0xf0
        let mut ema0 = vec![0u8; 0x38];
        write_word(&mut ema0, 0, 0);
        write_word(&mut ema0, 8, f_one_five);
        write_word(&mut ema0, 0x10, f_half);
        write_word(&mut ema0, 0x18, f_quarter);
        write_word(&mut ema0, 0x20, 9);
        write_time(&mut ema0, 0x28, t1);
        let ema0_id = push_alloc(&mut allocs, ema0);
        write_ring_header(orc, 0xb0, 1, ema0_id, 0, 1);
        write_word(orc, 0xd0, f_one_five);
        write_time(orc, 0xd8, t1);
        write_time(orc, 0xe4, t2);
        // lmpe @ +0xf0
        let mut ema1 = vec![0u8; 0x38];
        write_word(&mut ema1, 0, 1);
        write_word(&mut ema1, 8, f_one_five);
        write_word(&mut ema1, 0x10, f_half);
        write_word(&mut ema1, 0x18, f_quarter);
        write_word(&mut ema1, 0x20, 9);
        write_time(&mut ema1, 0x28, t1);
        let ema1_id = push_alloc(&mut allocs, ema1);
        write_ring_header(orc, 0xf0, 1, ema1_id, 0, 1);
        // psro @ +0x110, pmpo @ +0x130, pmep @ +0x150
        for (off, k, v) in [(0x110usize, 0u64, 55u64), (0x130, 0, 66), (0x150, 1, 77)] {
            let mut kv = vec![0u8; 0x10];
            write_word(&mut kv, 0, k);
            write_word(&mut kv, 8, v);
            let id = push_alloc(&mut allocs, kv);
            write_ring_header(orc, off, 1, id, 0, 1);
        }
        // mpcg @ +0x170
        let mut mpcg = vec![0u8; 0x30];
        mpcg[0] = 0;
        mpcg[1] = 0;
        write_word(&mut mpcg, 0x10, f_half);
        let mpcg_id = push_alloc(&mut allocs, mpcg);
        write_ring_header(orc, 0x170, 1, mpcg_id, 0, 1);

        // direct scalar/map/set fields
        write_word(r, 0x4a8, (-1000i64) as u64);
        write_word(r, 0x4b0, 2000);
        r[0x508] = 1;
        write_word(r, 0x4b8, 300);
        write_word(r, 0x4c0, 100);
        let mut cdv = vec![0u8; 0x18];
        write_day(&mut cdv, 0, d1);
        write_word(&mut cdv, 8, 11);
        write_word(&mut cdv, 0x10, 22);
        let cdv_id = push_alloc(&mut allocs, cdv);
        write_ring_header(r, 0x2f8, 1, cdv_id, 0, 1);
        write_u64_set(r, 0x4c8, &[4, 9], &mut allocs, &next_id);
        for (off, k, v) in [(0x318usize, 0u64, f_half), (0x338, 1, f_quarter), (0x358, 2, f_one_five)] {
            let mut kv = vec![0u8; 0x10];
            write_word(&mut kv, 0, k);
            write_word(&mut kv, 8, v);
            let id = push_alloc(&mut allocs, kv);
            write_ring_header(r, off, 1, id, 0, 1);
        }
        r[0x509] = 10;
        write_time(r, 0x4f0, t1);
        write_time(r, 0x4fc, t2);
        write_word(r, 0x4e0, f_one_five);
        write_word(r, 0x4e8, 44);
        // [17] moh = Main (Arm 0, word(+0) = niche_none)
        let moh = &mut r[0x378..0x4a8];
        write_word(moh, 0, niche_none);
        let mut m0 = vec![0u8; 0x10];
        write_word(&mut m0, 0, 0);
        write_word(&mut m0, 8, (-7i64) as u64);
        let m0_id = push_alloc(&mut allocs, m0);
        write_ring_header(moh, 0x8, 1, m0_id, 0, 1);
        let mut m1 = vec![0u8; 0x10];
        write_word(&mut m1, 0, 1);
        write_word(&mut m1, 8, 88);
        let m1_id = push_alloc(&mut allocs, m1);
        write_ring_header(moh, 0x28, 1, m1_id, 0, 1);
        write_word(moh, 0x48, 3000); // bucket_millis
        write_word(moh, 0x50, 12); // last_bucket
        write_u64_set(moh, 0x58, &[3], &mut allocs, &next_id);
    }
    // Row 1 (Hip3)
    {
        let r = &mut cls_rows[0x510..2 * 0x510];
        write_str(r, 0x18, "USDH", &mut allocs, &next_id);
        write_word(r, 0x50, 1);
        write_word(r, 0x58, 2);
        // oracle.ror.roc.d: n=1, mode=Enable(0)
        write_word(r, 0x148 + 0x18 + 0x60, 1);
        write_word(r, 0x4a8, 500);
        r[0x509] = 5;
        write_time(r, 0x4f0, t2);
        write_time(r, 0x4fc, t1);
        write_word(r, 0x4e0, f_half);
        write_word(r, 0x4e8, 55);
        // [17] moh = Hip3 (Arm 1, word(+0) < niche_none)
        let moh = &mut r[0x378..0x4a8];
        // [7] backstop @ +0..+0x48 (stride 0x28, val +8, key +0x10 Address)
        let mut bs_row = vec![0u8; 0x28];
        write_word(&mut bs_row, 8, 999);
        bs_row[0x10..0x10 + 20].copy_from_slice(&a2);
        let bs_id = push_alloc(&mut allocs, bs_row);
        write_dense_table(moh, 0, 1, bs_id, 1);
        // [9] fees @ +0x48..+0x90 (stride 0x30, val +0..+0x20, key +0x28)
        let mut fee_row = vec![0u8; 0x30];
        write_word(&mut fee_row, 0, f_quarter);
        fee_row[8] = 2; // Blocked
        write_time(&mut fee_row, 0x10, t1);
        write_word(&mut fee_row, 0x28, 9);
        let fee_id = push_alloc(&mut allocs, fee_row);
        write_dense_table(moh, 0x48, 1, fee_id, 1);
        // [8] star @ +0x90..+0xd0 (Some: m0 @ +0..+0x20, m1 @ +0x20..+0x40)
        let mut as_rows = vec![0u8; 2 * 0x16];
        as_rows[..20].copy_from_slice(&a1);
        as_rows[0x14] = 1; // r=true
        as_rows[0x15] = 0; // b=false
        as_rows[0x16..0x16 + 20].copy_from_slice(&a2);
        as_rows[0x16 + 0x14] = 2; // None
        let as_id = push_alloc(&mut allocs, as_rows);
        write_ring_header(moh, 0x90, 2, as_id, 0, 2);
        let mut mes_row = vec![0u8; 0x10];
        write_word(&mut mes_row, 0, 4);
        write_word(&mut mes_row, 8, 40);
        let mes_id = push_alloc(&mut allocs, mes_row);
        write_ring_header(moh, 0xb0, 1, mes_id, 0, 1);
        // [6] state @ +0xd0..+0xf8
        write_word(moh, 0xd0, 3);
        write_time(moh, 0xd8, t1);
        write_time(moh, 0xe4, t2);
        moh[0xf0] = 2; // ValidatorDisabled
        moh[0xf1] = 1;
        // [4] limits @ +0xf8..+0x128 (+0xf8 = daily_px_range, +0x100..+0x118 = 0..3, +0x120 = 5)
        write_word(moh, 0xf8, 105);
        write_word(moh, 0x100, 101);
        write_word(moh, 0x108, 102);
        write_word(moh, 0x110, 103);
        write_word(moh, 0x118, 104);
        write_word(moh, 0x120, 106);
        // [5] schema Box<0xb0> @ +0x128
        let mut bx = vec![0u8; 0xb0];
        write_str(&mut bx, 0, "dex1", &mut allocs, &next_id);
        write_str(&mut bx, 0x18, "Dex One", &mut allocs, &next_id);
        let mut cap_row = vec![0u8; 0x10];
        write_word(&mut cap_row, 0, 7);
        write_word(&mut cap_row, 8, 700);
        let cap_id = push_alloc(&mut allocs, cap_row);
        write_ring_header(&mut bx, 0x30, 1, cap_id, 0, 1);
        // sub_deployers: Ordinary(RegisterAsset=0 -> byte 8), Star(Order=5 -> byte 5)
        let mut sub_rows = vec![0u8; 2 * 0x20];
        sub_rows[0] = 8; // Ordinary(RegisterAsset) comes BEFORE Star(Order) in Ord!
        write_addr_set(&mut sub_rows, 8, &[a3], &mut allocs, &next_id);
        sub_rows[0x20] = 5; // Star(Order)
        write_addr_set(&mut sub_rows, 0x28, &[a4], &mut allocs, &next_id);
        let sub_id = push_alloc(&mut allocs, sub_rows);
        write_ring_header(&mut bx, 0x50, 2, sub_id, 0, 2);
        bx[0x70..0x84].copy_from_slice(&a1);
        bx[0x84] = 1;
        bx[0x85..0x99].copy_from_slice(&a2);
        bx[0x99] = 0; // fee_recipient = None
        let bx_id = push_alloc(&mut allocs, bx);
        write_word(moh, 0x128, bx_id);
    }
    let cls_id = push_alloc(&mut allocs, cls_rows);
    write_vec(&mut image, 0x7c0, 2, cls_id);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    // --- 3. Assert 100% EXACT parity across ALL 16/16 Locus children AND Exchange slot 0 (`locus`)! ---
    for child in 0..16 {
        let named_child = named_report.locus_children().nth(child).unwrap();
        let compact_child = compact_report.locus_children().nth(child).unwrap();
        let named_node = named_child
            .capture
            .unwrap_or_else(|| panic!("named locus 0.{child} ({}) missing", named_child.field));
        let compact_node = compact_child
            .capture
            .unwrap_or_else(|| panic!("compact locus 0.{child} ({}) missing", compact_child.field));
        assert_eq!(
            named_node, compact_node,
            "Locus child 0.{child} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_child.field
        );
        assert_eq!(
            encode_reduction_node(named_node).unwrap(),
            encode_reduction_node(compact_node).unwrap(),
            "encoded bytes mismatch on Locus 0.{child}"
        );
    }

    let named_slot0 = named_report.slots().next().unwrap();
    let compact_slot0 = compact_report.slots().next().unwrap();
    assert_eq!(
        named_slot0.capture, compact_slot0.capture,
        "Exchange slot 0 (`locus`) mismatch between named MessagePack and #115 compact visitor"
    );
    let Some(CaptureSlot::Value(n0)) = named_slot0.capture else {
        panic!("named Exchange slot 0 missing");
    };
    let Some(CaptureSlot::Value(c0)) = compact_slot0.capture else {
        panic!("compact Exchange slot 0 missing");
    };
    assert_eq!(
        encode_reduction_node(n0).unwrap(),
        encode_reduction_node(c0).unwrap(),
        "encoded bytes mismatch on Exchange slot 0 (`locus`)"
    );
}

#[test]
fn populated_bridge2_and_c_staking_match_compact_exchange_visitors() {
    let next_id = std::cell::Cell::new(80_000u64);
    let mut allocs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_str = |buf: &mut [u8], at: usize, s: &str, allocs: &mut BTreeMap<u64, Vec<u8>>| {
        if s.is_empty() {
            write_word(buf, at, 0);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, 0);
        } else {
            let id = push_alloc(allocs, s.as_bytes().to_vec());
            write_word(buf, at, s.len() as u64);
            write_word(buf, at + 8, id);
            write_word(buf, at + 16, s.len() as u64);
        }
    };
    let write_addr_set =
        |buf: &mut [u8], at: usize, addrs: &[[u8; 20]], allocs: &mut BTreeMap<u64, Vec<u8>>| {
            if addrs.is_empty() {
                write_word(buf, at, 0);
                write_word(buf, at + 8, 0);
                write_word(buf, at + 16, 0);
                return;
            }
            let mut node = vec![0u8; 0xe8];
            for (i, addr) in addrs.iter().enumerate() {
                node[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(addr);
            }
            node[0xe6..0xe8].copy_from_slice(&(addrs.len() as u16).to_le_bytes());
            let id = push_alloc(allocs, node);
            write_word(buf, at, id);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, addrs.len() as u64);
        };
    let write_ip_set =
        |buf: &mut [u8], at: usize, ips: &[[u8; 4]], allocs: &mut BTreeMap<u64, Vec<u8>>| {
            if ips.is_empty() {
                write_word(buf, at, 0);
                write_word(buf, at + 8, 0);
                write_word(buf, at + 16, 0);
                return;
            }
            let mut node = vec![0u8; 56];
            for (i, ip) in ips.iter().enumerate() {
                node[8 + i * 4..12 + i * 4].copy_from_slice(ip);
            }
            node[54..56].copy_from_slice(&(ips.len() as u16).to_le_bytes());
            let id = push_alloc(allocs, node);
            write_word(buf, at, id);
            write_word(buf, at + 8, 0);
            write_word(buf, at + 16, ips.len() as u64);
        };
    let mp_hex32 = |w: &[u8; 32]| -> Vec<u8> {
        let mut s = String::from("0x");
        for b in w {
            s.push_str(&format!("{b:02x}"));
        }
        mp_str(&s)
    };
    let mp_ip = |ip: [u8; 4]| -> Vec<u8> {
        mp_map(&[(
            mp_str("Ip"),
            mp_array(&[
                mp_u64(ip[0] as u64),
                mp_u64(ip[1] as u64),
                mp_u64(ip[2] as u64),
                mp_u64(ip[3] as u64),
            ]),
        )])
    };

    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let a4 = [0x44u8; 20];
    let mut k1 = [0u8; 32];
    k1[0] = 0x01;
    k1[31] = 0xaa;
    let mut k2 = [0u8; 32];
    k2[0] = 0x02;
    k2[31] = 0xbb;
    let mut h1 = [0u8; 32];
    h1[0] = 0x09;
    h1[31] = 0xfe;
    let t1 = "2024-06-01T12:34:56.123456789";
    let t2 = "2024-06-02T00:00:00";
    let f_half = 0.5f64.to_bits();
    let f_quarter = 0.25f64.to_bits();
    let f_one_five = 1.5f64.to_bits();

    // Signature with asymmetric r = 0x1234, s = 0xabcd56 -> proves LE U256 reversal!
    let mut sig_r_le = [0u8; 32];
    sig_r_le[0] = 0x34;
    sig_r_le[1] = 0x12;
    let mut sig_s_le = [0u8; 32];
    sig_s_le[0] = 0x56;
    sig_s_le[1] = 0xcd;
    sig_s_le[2] = 0xab;
    let sig_rmp = || {
        mp_map(&[
            (mp_str("r"), mp_str("0x1234")),
            (mp_str("s"), mp_str("0xabcd56")),
            (mp_str("v"), mp_u64(28)),
        ])
    };
    let ev_rmp = |b: u64, t: u64, ev: &str, i: u64, h: &[u8; 32]| {
        mp_map(&[
            (mp_str("b"), mp_u64(b)),
            (mp_str("t"), mp_u64(t)),
            (mp_str("e"), mp_str(ev)),
            (mp_str("i"), mp_u64(i)),
            (mp_str("h"), mp_hex32(h)),
        ])
    };
    let un_rmp = |u: &[u8; 20], n: u64| mp_map(&[(mp_str("u"), mp_addr(u)), (mp_str("n"), mp_u64(n))]);

    // --- 1. Build rich populated Slot 8 (`bridge2`) in named MessagePack ---
    let bridge2_rmp = mp_map(&[
        (
            mp_str("eth_id_to_deposit_votes"),
            mp_map(&[
                (mp_str("name"), mp_str("dep")),
                (
                    mp_str("hsc"),
                    mp_map(&[(mp_str("q"), mp_f64_bits(f_half)), (mp_str("i"), mp_f64_bits(f_quarter))]),
                ),
                (
                    mp_str("i"),
                    mp_array(&[mp_array(&[
                        ev_rmp(100, 2, "Deposit", 3, &h1),
                        mp_map(&[
                            (
                                mp_str("qst"),
                                mp_map(&[(
                                    mp_str("Q"),
                                    mp_map(&[(mp_str("user"), mp_addr(&a1)), (mp_str("usd"), mp_u64(500))]),
                                )]),
                            ),
                            (
                                mp_str("vts"),
                                mp_array(&[mp_array(&[
                                    mp_map(&[(mp_str("user"), mp_addr(&a1)), (mp_str("usd"), mp_u64(500))]),
                                    mp_map(&[
                                        (mp_str("vks"), mp_array(&[mp_array(&[mp_hex32(&k1), mp_nil()])])),
                                        (mp_str("hvs"), mp_array(&[mp_array(&[mp_addr(&a2), mp_nil()])])),
                                    ]),
                                ])]),
                            ),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (
            mp_str("finished_deposits_data"),
            mp_array(&[mp_array(&[
                ev_rmp(101, 4, "FinalizedWithdrawal", 5, &k2),
                mp_map(&[(mp_str("u"), mp_addr(&a2)), (mp_str("s"), mp_u64(777)), (mp_str("t"), mp_str(t1))]),
            ])]),
        ),
        (
            mp_str("dvp"),
            mp_array(&[mp_array(&[mp_str(t2), ev_rmp(102, 6, "RequestedWithdrawal", 7, &h1)])]),
        ),
        (mp_str("dvpd"), mp_f64_bits(f_one_five)),
        (
            mp_str("dvs"),
            mp_array(&[mp_array(&[
                mp_addr(&a1),
                mp_map(&[(mp_str("ms"), mp_str(t1)), (mp_str("nv"), mp_u64(3)), (mp_str("ne"), mp_u64(4))]),
            ])]),
        ),
        (mp_str("lfd"), mp_str(t2)),
        (
            mp_str("withdrawal_signatures"),
            mp_map(&[
                (mp_str("name"), mp_str("wsig")),
                (mp_str("hsc"), mp_array(&[])),
                (
                    mp_str("i"),
                    mp_array(&[mp_array(&[
                        un_rmp(&a1, 9),
                        mp_map(&[
                            (
                                mp_str("qst"),
                                mp_map(&[(
                                    mp_str("Q"),
                                    mp_map(&[
                                        (mp_str("destination"), mp_addr(&a3)),
                                        (mp_str("usd"), mp_u64(800)),
                                    ]),
                                )]),
                            ),
                            (
                                mp_str("vts"),
                                mp_array(&[mp_array(&[
                                    mp_map(&[
                                        (mp_str("destination"), mp_addr(&a3)),
                                        (mp_str("usd"), mp_u64(800)),
                                    ]),
                                    mp_map(&[
                                        (mp_str("vks"), mp_array(&[mp_array(&[mp_hex32(&k1), sig_rmp()])])),
                                        (mp_str("hvs"), mp_array(&[])),
                                    ]),
                                ])]),
                            ),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (
            mp_str("withdrawal_finalized_votes"),
            mp_map(&[
                (mp_str("name"), mp_str("wfin")),
                (mp_str("hsc"), mp_array(&[])),
                (
                    mp_str("i"),
                    mp_array(&[mp_array(&[
                        un_rmp(&a2, 10),
                        mp_map(&[
                            (mp_str("qst"), mp_map(&[(mp_str("Q"), mp_hex32(&h1))])),
                            (
                                mp_str("vts"),
                                mp_array(&[mp_array(&[
                                    mp_hex32(&h1),
                                    mp_map(&[
                                        (mp_str("vks"), mp_array(&[mp_array(&[mp_hex32(&k2), mp_nil()])])),
                                        (mp_str("hvs"), mp_array(&[])),
                                    ]),
                                ])]),
                            ),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (
            mp_str("finished_withdrawal_to_time"),
            mp_array(&[mp_array(&[un_rmp(&a3, 11), mp_str(t1)])]),
        ),
        (
            mp_str("validator_set_signatures"),
            mp_map(&[
                (mp_str("name"), mp_str("vssig")),
                (mp_str("hsc"), mp_array(&[])),
                (
                    mp_str("i"),
                    mp_array(&[mp_array(&[
                        mp_u64(5),
                        mp_map(&[
                            (mp_str("qst"), mp_map(&[(mp_str("Q"), mp_nil())])),
                            (
                                mp_str("vts"),
                                mp_array(&[mp_array(&[
                                    mp_nil(),
                                    mp_map(&[
                                        (mp_str("vks"), mp_array(&[mp_array(&[mp_hex32(&k1), sig_rmp()])])),
                                        (mp_str("hvs"), mp_array(&[])),
                                    ]),
                                ])]),
                            ),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (
            mp_str("validator_set_finalized_votes"),
            mp_map(&[
                (mp_str("name"), mp_str("vsfin")),
                (mp_str("hsc"), mp_array(&[])),
                (
                    mp_str("i"),
                    mp_array(&[mp_array(&[
                        mp_u64(6),
                        mp_map(&[
                            (mp_str("qst"), mp_str("N")),
                            (
                                mp_str("vts"),
                                mp_array(&[mp_array(&[
                                    mp_nil(),
                                    mp_map(&[
                                        (mp_str("vks"), mp_array(&[mp_array(&[mp_hex32(&k2), mp_nil()])])),
                                        (mp_str("hvs"), mp_array(&[])),
                                    ]),
                                ])]),
                            ),
                        ]),
                    ])]),
                ),
            ]),
        ),
        (mp_str("bal"), mp_u64(9999)),
        (mp_str("last_pruned_deposit_block_number"), mp_u64(50)),
        (mp_str("oaw"), mp_bool(true)),
        (
            mp_str("r"),
            mp_map(&[(mp_str("c"), mp_map(&[(mp_str("i"), mp_u64(123)), (mp_str("a"), mp_u64(456))]))]),
        ),
    ]);

    // --- 2. Build rich populated Slot 10 (`c_staking`) in named MessagePack ---
    let bg_rmp = |lb: u64, bm: u64| {
        mp_map(&[(mp_str("last_bucket"), mp_u64(lb)), (mp_str("bucket_millis"), mp_u64(bm))])
    };
    let vs_rmp = |max_n: Option<u64>, stake_u: &[u8; 20], e: u64, t: u64, hv_u: &[u8; 20]| {
        mp_map(&[
            (mp_str("max_n_validators"), max_n.map_or_else(mp_nil, mp_u64)),
            (
                mp_str("validator_to_stake"),
                mp_map(&[(mp_addr(stake_u), mp_map(&[(mp_str("e"), mp_u64(e)), (mp_str("t"), mp_u64(t))]))]),
            ),
            (mp_str("hv"), mp_array(&[mp_addr(hv_u)])),
        ])
    };
    let c_staking_rmp = mp_map(&[
        (
            mp_str("stakes"),
            mp_map(&[
                (
                    mp_str("epoch_values"),
                    mp_map(&[
                        (mp_str("initial_round"), mp_u64(1)),
                        (mp_str("round_to_val"), mp_map(&[(mp_u64(1), vs_rmp(Some(21), &a1, 100, 200, &a2))])),
                    ]),
                ),
                (mp_str("current"), vs_rmp(None, &a2, 300, 400, &a3)),
                (mp_str("period"), mp_u64(10)),
                (mp_str("n_keep"), mp_u64(5)),
                (mp_str("current_round"), mp_u64(2)),
            ]),
        ),
        (mp_str("allowed_validators"), mp_array(&[mp_addr(&a1)])),
        (mp_str("allow_all_validators"), mp_bool(true)),
        (mp_str("broadcasters"), mp_array(&[mp_addr(&a2)])),
        (
            mp_str("validator_to_profile"),
            mp_map(&[(
                mp_addr(&a1),
                mp_map(&[
                    (mp_str("node_ip"), mp_ip([10, 20, 30, 40])),
                    (mp_str("name"), mp_str("val1")),
                    (mp_str("description"), mp_str("desc1")),
                    (mp_str("delegations_disabled"), mp_bool(true)),
                    (mp_str("commission_bps"), mp_u64(500)),
                    (mp_str("signer"), mp_addr(&a3)),
                ]),
            )]),
        ),
        (
            mp_str("delegations"),
            mp_map(&[
                (
                    mp_str("user_to_delegations"),
                    mp_map(&[(
                        mp_addr(&a2),
                        mp_map(&[(
                            mp_addr(&a1),
                            mp_map(&[(mp_str("t"), mp_str(t1)), (mp_str("w"), mp_u64(555))]),
                        )]),
                    )]),
                ),
                (
                    mp_str("validator_to_state"),
                    mp_map(&[(
                        mp_addr(&a1),
                        mp_map(&[
                            (mp_str("total_delegated"), mp_u64(555)),
                            (
                                mp_str("delegator_to_epoch_delegation"),
                                mp_map(&[(
                                    mp_addr(&a2),
                                    mp_map(&[
                                        (mp_str("c"), mp_u64(555)),
                                        (mp_str("m"), mp_u64(444)),
                                        (mp_str("e"), mp_u64(2)),
                                    ]),
                                )]),
                            ),
                        ]),
                    )]),
                ),
            ]),
        ),
        (
            mp_str("proposals"),
            mp_map(&[(
                mp_hex32(&k1),
                mp_map(&[
                    (mp_str("title"), mp_str("prop1")),
                    (mp_str("description"), mp_str("body1")),
                    (mp_str("end"), mp_str(t2)),
                    (
                        mp_str("votes"),
                        mp_map(&[(
                            mp_addr(&a1),
                            mp_map(&[(mp_str("choice"), mp_str("abstain")), (mp_str("weight"), mp_u64(77))]),
                        )]),
                    ),
                    (mp_str("proposer"), mp_addr(&a2)),
                    (mp_str("quorum"), mp_u64(1000)),
                    (mp_str("category"), mp_str("ecosystem")),
                ]),
            )]),
        ),
        (mp_str("stakes_decay_bucket_guard"), bg_rmp(1, 1000)),
        (
            mp_str("jailed_signers"),
            mp_map(&[
                (
                    mp_str("epoch_values"),
                    mp_map(&[
                        (mp_str("initial_round"), mp_u64(3)),
                        (mp_str("round_to_val"), mp_map(&[(mp_u64(3), mp_array(&[mp_addr(&a4)]))])),
                    ]),
                ),
                (mp_str("current"), mp_array(&[mp_addr(&a3)])),
                (mp_str("period"), mp_u64(20)),
                (mp_str("n_keep"), mp_u64(4)),
                (mp_str("current_round"), mp_u64(5)),
            ]),
        ),
        (
            mp_str("jvt"),
            mp_map(&[
                (mp_str("name"), mp_str("jail")),
                (mp_str("hsc"), mp_array(&[])),
                (
                    mp_str("i"),
                    mp_map(&[
                        (
                            mp_addr(&a1),
                            mp_map(&[
                                (mp_str("qst"), mp_map(&[(mp_str("Q"), mp_nil())])),
                                (
                                    mp_str("vts"),
                                    mp_array(&[mp_array(&[
                                        mp_nil(),
                                        mp_map(&[
                                            (mp_str("vks"), mp_map(&[(mp_addr(&a2), mp_str(t1))])),
                                            (mp_str("hvs"), mp_array(&[])),
                                        ]),
                                    ])]),
                                ),
                            ]),
                        ),
                        (
                            mp_addr(&a2),
                            mp_map(&[(mp_str("qst"), mp_str("N")), (mp_str("vts"), mp_array(&[]))]),
                        ),
                    ]),
                ),
            ]),
        ),
        (mp_str("jail_until"), mp_map(&[(mp_addr(&a3), mp_str(t2))])),
        (mp_str("signer_to_last_manual_unjail_time"), mp_map(&[(mp_addr(&a4), mp_str(t1))])),
        (
            mp_str("retired_signers"),
            mp_map(&[(
                mp_addr(&a4),
                mp_map(&[(mp_str("validator"), mp_addr(&a1)), (mp_str("last_epoch_round"), mp_u64(9))]),
            )]),
        ),
        (mp_str("native_token_reserve"), mp_u64(8888)),
        (mp_str("stage_reward_bucket_guard"), bg_rmp(2, 2000)),
        (mp_str("validator_to_staged_rewards"), mp_map(&[(mp_addr(&a1), mp_u64(666))])),
        (mp_str("distribute_reward_bucket_guard"), bg_rmp(3, 3000)),
        (
            mp_str("user_states"),
            mp_map(&[(
                mp_addr(&a2),
                mp_map(&[(mp_str("b"), mp_u64(321)), (mp_str("l"), mp_str(t1))]),
            )]),
        ),
        (
            mp_str("pending_withdrawals"),
            mp_map(&[
                (
                    mp_str("queue"),
                    mp_array(&[mp_array(&[
                        mp_str(t2),
                        mp_array(&[mp_map(&[(mp_str("user"), mp_addr(&a2)), (mp_str("wei"), mp_u64(111))])]),
                    ])]),
                ),
                (
                    mp_str("user_to_total_withdrawal"),
                    mp_map(&[(
                        mp_addr(&a2),
                        mp_map(&[(mp_str("wei"), mp_u64(111)), (mp_str("n"), mp_u64(1))]),
                    )]),
                ),
            ]),
        ),
        (mp_str("self_delegation_requirement"), mp_u64(10000)),
        (mp_str("disabled_validators"), mp_array(&[mp_addr(&a4)])),
        (mp_str("disabled_node_ips"), mp_array(&[mp_ip([192, 168, 1, 2])])),
        (
            mp_str("validator_to_state"),
            mp_map(&[(
                mp_addr(&a1),
                mp_map(&[
                    (mp_str("register_time"), mp_str(t1)),
                    (mp_str("last_signer_change_time"), mp_str(t2)),
                    (mp_str("delegations_blocked"), mp_bool(true)),
                ]),
            )]),
        ),
        (mp_str("lsc"), mp_str(t2)),
        (mp_str("gms"), mp_f64_bits(f_half)),
        (mp_str("vms"), mp_f64_bits(f_quarter)),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    state.exchange.fields[1] = None;
    state.exchange.fields[2] = None;
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    for child in [1usize, 2, 3, 4, 7, 8, 10, 11, 12, 15] {
        state.locus.fields[child] = None;
    }
    state.exchange.fields[8] = Some(&bridge2_rmp);
    state.exchange.fields[10] = Some(&c_staking_rmp);
    state.exchange.fields[32] = None;
    state.exchange.fields[39] = None;
    state.exchange.fields[41] = None;

    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();

    // --- 3. Materialize identical Slots 8 & 10 in #115 compact 0x42c8 image ---
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);

    let write_event = |buf: &mut [u8], at: usize, b: u64, t: u64, ev: u8, i: u64, h: &[u8; 32]| {
        write_word(buf, at, b);
        write_word(buf, at + 8, t);
        write_word(buf, at + 16, i);
        buf[at + 24..at + 56].copy_from_slice(h);
        buf[at + 56] = ev;
    };
    let write_un = |buf: &mut [u8], at: usize, u: &[u8; 20], n: u64| {
        write_word(buf, at, n);
        buf[at + 8..at + 28].copy_from_slice(u);
    };
    let write_sig_entry = |buf: &mut [u8], at: usize, k: &[u8; 32]| {
        buf[at..at + 32].copy_from_slice(k);
        buf[at + 32..at + 64].copy_from_slice(&sig_r_le);
        buf[at + 64..at + 96].copy_from_slice(&sig_s_le);
        buf[at + 96] = 28;
    };

    // Slot 8 `bridge2` @ 0xba0..0xd88
    let b8 = 0xba0usize;
    // [14] Reserve::C @ +0
    image[b8..b8 + 4].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, b8 + 8, 123);
    write_word(&mut image, b8 + 16, 456);
    // [0] Tracker::First @ +24
    write_str(&mut image, b8 + 24, "dep", &mut allocs);
    write_word(&mut image, b8 + 24 + 56, f_half);
    write_word(&mut image, b8 + 24 + 64, f_quarter);
    let mut t1_row = vec![0u8; 136];
    write_event(&mut t1_row, 0, 100, 2, 0, 3, &h1);
    t1_row[64..68].copy_from_slice(&0u32.to_le_bytes()); // Quorum::Q
    write_un(&mut t1_row, 64 + 8, &a1, 500);
    let mut t1_in = vec![0u8; 96];
    write_un(&mut t1_in, 0, &a1, 500);
    let t1_vks = push_alloc(&mut allocs, k1.to_vec());
    write_ring_header(&mut t1_in, 32, 1, t1_vks, 0, 1);
    let t1_hvs = push_alloc(&mut allocs, a2.to_vec());
    write_ring_header(&mut t1_in, 64, 1, t1_hvs, 0, 1);
    let t1_in_id = push_alloc(&mut allocs, t1_in);
    write_ring_header(&mut t1_row, 64 + 40, 1, t1_in_id, 0, 1);
    let t1_id = push_alloc(&mut allocs, t1_row);
    write_ring_header(&mut image, b8 + 24 + 24, 1, t1_id, 0, 1);
    // [2] dvp @ +96 (stride 80: time @ +0, EventId @ +16)
    let mut dvp_row = vec![0u8; 80];
    write_time(&mut dvp_row, 0, t2);
    write_event(&mut dvp_row, 16, 102, 6, 2, 7, &h1);
    let dvp_id = push_alloc(&mut allocs, dvp_row);
    write_ring_header(&mut image, b8 + 96, 1, dvp_id, 0, 1);
    // [6] Tracker::Second @ +128
    write_str(&mut image, b8 + 128, "wsig", &mut allocs);
    let mut t2_row = vec![0u8; 104];
    write_un(&mut t2_row, 0, &a1, 9);
    t2_row[32..36].copy_from_slice(&0u32.to_le_bytes());
    write_un(&mut t2_row, 32 + 8, &a3, 800);
    let mut t2_in = vec![0u8; 96];
    write_un(&mut t2_in, 0, &a3, 800);
    let mut t2_vks = vec![0u8; 104];
    write_sig_entry(&mut t2_vks, 0, &k1);
    let t2_vks_id = push_alloc(&mut allocs, t2_vks);
    write_ring_header(&mut t2_in, 32, 1, t2_vks_id, 0, 1);
    let t2_in_id = push_alloc(&mut allocs, t2_in);
    write_ring_header(&mut t2_row, 32 + 40, 1, t2_in_id, 0, 1);
    let t2_id = push_alloc(&mut allocs, t2_row);
    write_ring_header(&mut image, b8 + 128 + 24, 1, t2_id, 0, 1);
    // [7] Tracker::Third @ +184
    write_str(&mut image, b8 + 184, "wfin", &mut allocs);
    let mut t3_row = vec![0u8; 104];
    write_un(&mut t3_row, 0, &a2, 10);
    let mut t3_in = vec![0u8; 96];
    t3_in[..32].copy_from_slice(&h1);
    let t3_vks = push_alloc(&mut allocs, k2.to_vec());
    write_ring_header(&mut t3_in, 32, 1, t3_vks, 0, 1);
    let t3_in_id = push_alloc(&mut allocs, t3_in);
    write_ring_header(&mut t3_row, 32, 1, t3_in_id, 0, 1);
    t3_row[32 + 32] = 0; // Quorum::Q
    t3_row[32 + 33..32 + 65].copy_from_slice(&h1);
    let t3_id = push_alloc(&mut allocs, t3_row);
    write_ring_header(&mut image, b8 + 184 + 24, 1, t3_id, 0, 1);
    // [9] Tracker::Fourth @ +240
    write_str(&mut image, b8 + 240, "vssig", &mut allocs);
    let mut t4_row = vec![0u8; 48];
    write_word(&mut t4_row, 0, 5);
    let mut t4_in = vec![0u8; 64];
    let mut t4_vks = vec![0u8; 104];
    write_sig_entry(&mut t4_vks, 0, &k1);
    let t4_vks_id = push_alloc(&mut allocs, t4_vks);
    write_ring_header(&mut t4_in, 0, 1, t4_vks_id, 0, 1);
    let t4_in_id = push_alloc(&mut allocs, t4_in);
    write_ring_header(&mut t4_row, 8, 1, t4_in_id, 0, 1);
    t4_row[8 + 32] = 0; // Quorum::Q
    let t4_id = push_alloc(&mut allocs, t4_row);
    write_ring_header(&mut image, b8 + 240 + 24, 1, t4_id, 0, 1);
    // [10] Tracker::Fifth @ +296
    write_str(&mut image, b8 + 296, "vsfin", &mut allocs);
    let mut t5_row = vec![0u8; 48];
    write_word(&mut t5_row, 0, 6);
    let mut t5_in = vec![0u8; 64];
    let t5_vks = push_alloc(&mut allocs, k2.to_vec());
    write_ring_header(&mut t5_in, 0, 1, t5_vks, 0, 1);
    let t5_in_id = push_alloc(&mut allocs, t5_in);
    write_ring_header(&mut t5_row, 8, 1, t5_in_id, 0, 1);
    t5_row[8 + 32] = 1; // Quorum::N
    let t5_id = push_alloc(&mut allocs, t5_row);
    write_ring_header(&mut image, b8 + 296 + 24, 1, t5_id, 0, 1);
    // [1] finished_deposits_data @ +352 (stride 104)
    let mut fd_row = vec![0u8; 104];
    write_event(&mut fd_row, 0, 101, 4, 3, 5, &k2);
    write_word(&mut fd_row, 64, 777);
    write_time(&mut fd_row, 72, t1);
    fd_row[84..104].copy_from_slice(&a2);
    let fd_id = push_alloc(&mut allocs, fd_row);
    write_ring_header(&mut image, b8 + 352, 1, fd_id, 0, 1);
    // [4] dvs @ +384 (stride 56)
    let mut dvs_row = vec![0u8; 56];
    dvs_row[..20].copy_from_slice(&a1);
    write_word(&mut dvs_row, 24, 3);
    write_word(&mut dvs_row, 32, 4);
    write_time(&mut dvs_row, 40, t1);
    let dvs_id = push_alloc(&mut allocs, dvs_row);
    write_ring_header(&mut image, b8 + 384, 1, dvs_id, 0, 1);
    // [8] finished_withdrawal_to_time @ +416 (stride 48)
    let mut fw_row = vec![0u8; 48];
    write_un(&mut fw_row, 0, &a3, 11);
    write_time(&mut fw_row, 32, t1);
    let fw_id = push_alloc(&mut allocs, fw_row);
    write_ring_header(&mut image, b8 + 416, 1, fw_id, 0, 1);
    // scalars: [3] dvpd @ +448, [11] bal @ +456, [12] last_pruned @ +464, [5] lfd @ +472, [13] oaw @ +484
    write_word(&mut image, b8 + 448, f_one_five);
    write_word(&mut image, b8 + 456, 9999);
    write_word(&mut image, b8 + 464, 50);
    write_time(&mut image, b8 + 472, t2);
    image[b8 + 484] = 1;

    // Slot 10 `c_staking` @ 0xd88..0x10e8
    let b10 = 0xd88usize;
    let write_vs = |buf: &mut [u8], at: usize, max_n: Option<u64>, u: &[u8; 20], e: u64, t: u64, hv: &[u8; 20], allocs: &mut BTreeMap<u64, Vec<u8>>| {
        if let Some(m) = max_n {
            buf[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            write_word(buf, at + 8, m);
        }
        let mut srow = vec![0u8; 40];
        srow[..20].copy_from_slice(u);
        write_word(&mut srow, 24, e);
        write_word(&mut srow, 32, t);
        let sid = push_alloc(allocs, srow);
        write_ring_header(buf, at + 16, 1, sid, 0, 1);
        write_addr_set(buf, at + 48, &[*hv], allocs);
    };
    // [0] stakes @ +0..+136: current @ +0..+72, epoch_values.round_to_val @ +72..+104, initial_round @ +104, period @ +112, n_keep @ +120, current_round @ +128
    write_vs(&mut image, b10, None, &a2, 300, 400, &a3, &mut allocs);
    let mut rtv = vec![0u8; 80];
    write_word(&mut rtv, 0, 1);
    write_vs(&mut rtv, 8, Some(21), &a1, 100, 200, &a2, &mut allocs);
    let rtv_id = push_alloc(&mut allocs, rtv);
    write_ring_header(&mut image, b10 + 72, 1, rtv_id, 0, 1);
    write_word(&mut image, b10 + 104, 1);
    write_word(&mut image, b10 + 112, 10);
    write_word(&mut image, b10 + 120, 5);
    write_word(&mut image, b10 + 128, 2);
    // [13] native_token_reserve @ +136
    image[b10 + 136..b10 + 140].copy_from_slice(&1u32.to_le_bytes());
    write_word(&mut image, b10 + 144, 8888);
    // [9] jvt @ +152..+208
    write_str(&mut image, b10 + 152, "jail", &mut allocs);
    let mut jrows = vec![0u8; 2 * 64];
    jrows[..20].copy_from_slice(&a1);
    let mut j_in = vec![0u8; 64];
    let mut j_vk = vec![0u8; 32];
    j_vk[..20].copy_from_slice(&a2);
    write_time(&mut j_vk, 20, t1);
    let j_vk_id = push_alloc(&mut allocs, j_vk);
    write_ring_header(&mut j_in, 0, 1, j_vk_id, 0, 1);
    let j_in_id = push_alloc(&mut allocs, j_in);
    write_ring_header(&mut jrows, 24, 1, j_in_id, 0, 1);
    jrows[24 + 32] = 0; // JailQuorum::Q
    jrows[64..84].copy_from_slice(&a2);
    jrows[64 + 24 + 32] = 1; // JailQuorum::N
    let j_id = push_alloc(&mut allocs, jrows);
    write_ring_header(&mut image, b10 + 152 + 24, 2, j_id, 0, 2);
    // [4] validator_to_profile @ +208 (stride 112, val +24)
    let mut prof = vec![0u8; 112];
    prof[..20].copy_from_slice(&a1);
    write_str(&mut prof, 24, "val1", &mut allocs);
    write_str(&mut prof, 24 + 24, "desc1", &mut allocs);
    write_word(&mut prof, 24 + 48, 500);
    prof[24 + 56..24 + 60].copy_from_slice(&[10, 20, 30, 40]);
    prof[24 + 60..24 + 80].copy_from_slice(&a3);
    prof[24 + 80] = 1;
    let prof_id = push_alloc(&mut allocs, prof);
    write_ring_header(&mut image, b10 + 208, 1, prof_id, 0, 1);
    // [5] delegations @ +240 (user_to_delegations) and +272 (validator_to_state)
    let mut ud_in = vec![0u8; 48];
    ud_in[..20].copy_from_slice(&a1);
    write_word(&mut ud_in, 24, 555);
    write_time(&mut ud_in, 32, t1);
    let ud_in_id = push_alloc(&mut allocs, ud_in);
    let mut ud_out = vec![0u8; 56];
    ud_out[..20].copy_from_slice(&a2);
    write_ring_header(&mut ud_out, 24, 1, ud_in_id, 0, 1);
    let ud_out_id = push_alloc(&mut allocs, ud_out);
    write_ring_header(&mut image, b10 + 240, 1, ud_out_id, 0, 1);
    let mut ds_in = vec![0u8; 48];
    ds_in[..20].copy_from_slice(&a2);
    write_word(&mut ds_in, 24, 555);
    write_word(&mut ds_in, 32, 444);
    write_word(&mut ds_in, 40, 2);
    let ds_in_id = push_alloc(&mut allocs, ds_in);
    let mut ds_out = vec![0u8; 64];
    ds_out[..20].copy_from_slice(&a1);
    write_ring_header(&mut ds_out, 24, 1, ds_in_id, 0, 1);
    write_word(&mut ds_out, 24 + 32, 555);
    let ds_out_id = push_alloc(&mut allocs, ds_out);
    write_ring_header(&mut image, b10 + 272, 1, ds_out_id, 0, 1);
    // [6] proposals @ +304 (stride 160, val +32)
    let mut prop = vec![0u8; 160];
    prop[..32].copy_from_slice(&k1);
    write_str(&mut prop, 32, "prop1", &mut allocs);
    write_str(&mut prop, 32 + 24, "body1", &mut allocs);
    let mut pv = vec![0u8; 40];
    pv[..20].copy_from_slice(&a1);
    write_word(&mut pv, 24, 77);
    pv[32] = 2; // Abstain
    let pv_id = push_alloc(&mut allocs, pv);
    write_ring_header(&mut prop, 32 + 48, 1, pv_id, 0, 1);
    write_word(&mut prop, 32 + 80, 1000);
    write_time(&mut prop, 32 + 88, t2);
    prop[32 + 100..32 + 120].copy_from_slice(&a2);
    prop[32 + 120] = 2; // Ecosystem
    let prop_id = push_alloc(&mut allocs, prop);
    write_ring_header(&mut image, b10 + 304, 1, prop_id, 0, 1);
    // [8] jailed_signers @ +336..+424
    let mut js_row = vec![0u8; 32];
    write_word(&mut js_row, 0, 3);
    write_addr_set(&mut js_row, 8, &[a4], &mut allocs);
    let js_id = push_alloc(&mut allocs, js_row);
    write_ring_header(&mut image, b10 + 336, 1, js_id, 0, 1);
    write_word(&mut image, b10 + 336 + 32, 3);
    write_word(&mut image, b10 + 336 + 40, 20);
    write_addr_set(&mut image, b10 + 336 + 48, &[a3], &mut allocs);
    write_word(&mut image, b10 + 336 + 72, 4);
    write_word(&mut image, b10 + 336 + 80, 5);
    // [10] jail_until @ +424, [11] signer_to_last_manual_unjail_time @ +456
    for (off, u, tm) in [(424usize, &a3, t2), (456, &a4, t1)] {
        let mut at_row = vec![0u8; 32];
        at_row[..20].copy_from_slice(u);
        write_time(&mut at_row, 20, tm);
        let id = push_alloc(&mut allocs, at_row);
        write_ring_header(&mut image, b10 + off, 1, id, 0, 1);
    }
    // [12] retired_signers @ +488 (stride 56)
    let mut rs_row = vec![0u8; 56];
    rs_row[..20].copy_from_slice(&a4);
    write_word(&mut rs_row, 24, 9);
    rs_row[32..52].copy_from_slice(&a1);
    let rs_id = push_alloc(&mut allocs, rs_row);
    write_ring_header(&mut image, b10 + 488, 1, rs_id, 0, 1);
    // [15] validator_to_staged_rewards @ +520 (stride 32)
    let mut sr_row = vec![0u8; 32];
    sr_row[..20].copy_from_slice(&a1);
    write_word(&mut sr_row, 24, 666);
    let sr_id = push_alloc(&mut allocs, sr_row);
    write_ring_header(&mut image, b10 + 520, 1, sr_id, 0, 1);
    // [17] user_states @ +552 (stride 48)
    let mut cus_row = vec![0u8; 48];
    cus_row[..20].copy_from_slice(&a2);
    write_word(&mut cus_row, 24, 321);
    write_time(&mut cus_row, 32, t1);
    let cus_id = push_alloc(&mut allocs, cus_row);
    write_ring_header(&mut image, b10 + 552, 1, cus_id, 0, 1);
    // [18] pending_withdrawals @ +584 (queue, stride 40) and +616 (user_to_total_withdrawal, stride 40)
    let mut w_item = vec![0u8; 32];
    write_word(&mut w_item, 0, 111);
    w_item[8..28].copy_from_slice(&a2);
    let w_item_id = push_alloc(&mut allocs, w_item);
    let mut q_row = vec![0u8; 40];
    write_time(&mut q_row, 0, t2);
    write_word(&mut q_row, 16, 1);
    write_word(&mut q_row, 24, w_item_id);
    write_word(&mut q_row, 32, 1);
    let q_id = push_alloc(&mut allocs, q_row);
    write_ring_header(&mut image, b10 + 584, 1, q_id, 0, 1);
    let mut tw_row = vec![0u8; 40];
    tw_row[..20].copy_from_slice(&a2);
    write_word(&mut tw_row, 24, 111);
    write_word(&mut tw_row, 32, 1);
    let tw_id = push_alloc(&mut allocs, tw_row);
    write_ring_header(&mut image, b10 + 616, 1, tw_id, 0, 1);
    // [22] validator_to_state @ +648 (stride 48)
    let mut cvs_row = vec![0u8; 48];
    cvs_row[..20].copy_from_slice(&a1);
    write_time(&mut cvs_row, 20, t1);
    write_time(&mut cvs_row, 32, t2);
    cvs_row[44] = 1;
    let cvs_id = push_alloc(&mut allocs, cvs_row);
    write_ring_header(&mut image, b10 + 648, 1, cvs_id, 0, 1);
    // bucket guards: [7] @ +680, [14] @ +696, [16] @ +712 (+0 = bucket_millis, +8 = last_bucket)
    for (off, bm, lb) in [(680usize, 1000u64, 1u64), (696, 2000, 2), (712, 3000, 3)] {
        write_word(&mut image, b10 + off, bm);
        write_word(&mut image, b10 + off + 8, lb);
    }
    // sets & scalars
    write_addr_set(&mut image, b10 + 728, &[a1], &mut allocs);
    write_addr_set(&mut image, b10 + 752, &[a2], &mut allocs);
    write_word(&mut image, b10 + 776, 10000);
    write_addr_set(&mut image, b10 + 784, &[a4], &mut allocs);
    write_ip_set(&mut image, b10 + 808, &[[192, 168, 1, 2]], &mut allocs);
    write_word(&mut image, b10 + 832, f_half);
    write_word(&mut image, b10 + 840, f_quarter);
    write_time(&mut image, b10 + 848, t2);
    image[b10 + 860] = 1;

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    for slot in [8usize, 10] {
        let named_slot = named_report.slots().nth(slot).unwrap();
        let compact_slot = compact_report.slots().nth(slot).unwrap();
        assert_eq!(
            named_slot.capture, compact_slot.capture,
            "slot {slot} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_slot.field
        );
        let Some(CaptureSlot::Value(n)) = named_slot.capture else {
            panic!("named slot {slot} missing");
        };
        let Some(CaptureSlot::Value(c)) = compact_slot.capture else {
            panic!("compact slot {slot} missing");
        };
        assert_eq!(
            encode_reduction_node(n).unwrap(),
            encode_reduction_node(c).unwrap(),
            "encoded bytes mismatch on slot {slot}"
        );
    }
}

/// Full populated cross-format parity across Exchange slots 2 (`spot_books`)
/// and 1 (`perp_dexs`): exercises all 8 `Book` fields (signed negative &
/// positive levels, priority maps/queues, `oid_to_key`, `cloid_tracker`,
/// `bod` Vacant + Occupied with `Relationships`/`Description::TwapSlice` +
/// `Limit`/`Cloid`/`Builder`+`BuilderShare`/`Tif`/`priority_rate`, `user_states`
/// with `BTreeSet<u64>`, `reduce_only_oids`, `Untriggered::Trigger` `tp`/`sl`,
/// `Untriggered::Trailing` with `Retrace::Pct`/`Px`), all 9 `FundingTracker`
/// fields, all 3 `TwapTracker<Perp>` collections, and `perp_to_annotation`
/// across 2 `PerpDex` entries (second with empty `books`), verifying exact
/// byte-for-byte parity between `from_state_file_extended` and the `#115`
/// compact Exchange visitors (`spot_books.rs` & `perp_dexs.rs`).
#[test]
fn populated_spot_books_and_perp_dexs_match_compact_exchange_visitors() {
    const HEIGHT: u64 = 115;
    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let a4 = [0x44u8; 20];
    let t1 = "2025-07-01T00:00:00";
    let t2 = "2025-07-02T12:34:56.789";
    let f_one_five = 1.5_f64.to_bits();
    let f_half = 0.5_f64.to_bits();
    let f_neg_zero = 1u64 << 63;
    let cloid1: [u8; 16] = [
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0xb0,
    ];
    let cloid2: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];
    let mp_cloid = |c: &[u8; 16]| {
        let mut s = String::from("0x");
        for b in c {
            s.push_str(&format!("{b:02x}"));
        }
        mp_str(&s)
    };
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let next_id = std::cell::Cell::new(70_000u64);
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_u64_set =
        |buf: &mut [u8], off: usize, vals: &[u64], allocs: &mut BTreeMap<u64, Vec<u8>>| {
            if vals.is_empty() {
                write_word(buf, off, 0);
                write_word(buf, off + 8, 0);
                write_word(buf, off + 16, 0);
                return;
            }
            assert!(vals.len() <= 11);
            let mut node = vec![0u8; 0x68];
            for (i, &v) in vals.iter().enumerate() {
                write_word(&mut node, 8 + i * 8, v);
            }
            node[0x62..0x64].copy_from_slice(&(vals.len() as u16).to_le_bytes());
            let id = push_alloc(allocs, node);
            write_word(buf, off, id);
            write_word(buf, off + 8, 0);
            write_word(buf, off + 16, vals.len() as u64);
        };
    let write_dense = |buf: &mut [u8], off: usize, ptr: u64, len: u64| {
        write_word(buf, off, len);
        write_word(buf, off + 8, ptr);
        write_word(buf, off + 16, len);
        write_word(buf, off + 48, len);
    };
    let write_vec = |buf: &mut [u8], off: usize, ptr: u64, len: u64| {
        write_word(buf, off, len);
        write_word(buf, off + 8, ptr);
        write_word(buf, off + 16, len);
    };
    let write_string_field =
        |buf: &mut [u8], off: usize, text: &str, allocs: &mut BTreeMap<u64, Vec<u8>>| {
            let ptr = if text.is_empty() {
                0
            } else {
                push_alloc(allocs, text.as_bytes().to_vec())
            };
            write_vec(buf, off, ptr, text.len() as u64);
        };

    let build_full_book_rmp = |asset: u64| {
        let core_full = mp_map(&[
            (mp_str("t"), mp_u64(999)),
            (mp_str("S"), mp_u64(50)),
            (mp_str("r"), mp_bool(true)),
            (
                mp_str("R"),
                mp_map(&[
                    (mp_str("c"), mp_array(&[mp_u64(101), mp_u64(102)])),
                    (mp_str("p"), mp_u64(77)),
                    (mp_str("s"), mp_u64(88)),
                ]),
            ),
            (mp_str("d"), mp_map(&[(mp_str("w"), mp_u64(42))])),
            (mp_str("c"), mp_cloid(&cloid1)),
            (
                mp_str("b"),
                mp_map(&[
                    (mp_str("b"), mp_addr(&a3)),
                    (mp_str("f"), mp_u64(15)),
                    (
                        mp_str("s"),
                        mp_array(&[mp_map(&[
                            (mp_str("b"), mp_addr(&a4)),
                            (mp_str("s"), mp_u64(500)),
                        ])]),
                    ),
                ]),
            ),
            (mp_str("s"), mp_str("B")),
            (mp_str("l"), mp_u64(65536)),
        ]);
        let core_min = mp_map(&[(mp_str("s"), mp_str("A")), (mp_str("l"), mp_u64(200))]);
        let trig_sl = mp_map(&[
            (mp_str("c"), core_min.clone()),
            (
                mp_str("t"),
                mp_map(&[
                    (mp_str("m"), mp_bool(true)),
                    (mp_str("p"), mp_u64(800)),
                    (mp_str("t"), mp_str("sl")),
                ]),
            ),
        ]);
        let trig_tp = mp_map(&[
            (mp_str("c"), core_min.clone()),
            (
                mp_str("t"),
                mp_map(&[
                    (mp_str("m"), mp_bool(false)),
                    (mp_str("p"), mp_u64(900)),
                    (mp_str("t"), mp_str("tp")),
                ]),
            ),
        ]);
        mp_map(&[
            (
                mp_str("halfs"),
                mp_array(&[
                    mp_map(&[(
                        mp_str("levels"),
                        mp_array(&[
                            mp_array(&[
                                mp_i64(-3),
                                mp_map(&[(
                                    mp_str("s"),
                                    mp_map(&[(mp_str("s"), mp_u64(30)), (mp_str("n"), mp_u64(1))]),
                                )]),
                            ]),
                            mp_array(&[
                                mp_i64(-2),
                                mp_map(&[
                                    (mp_str("f"), mp_u64(0)),
                                    (mp_str("l"), mp_u64(2)),
                                    (
                                        mp_str("p"),
                                        mp_array(&[
                                            mp_array(&[
                                                mp_map(&[
                                                    (mp_str("r"), mp_u64(4)),
                                                    (mp_str("o"), mp_u64(6)),
                                                ]),
                                                mp_u64(10),
                                            ]),
                                            mp_array(&[
                                                mp_map(&[
                                                    (mp_str("r"), mp_u64(3)),
                                                    (mp_str("o"), mp_u64(9)),
                                                ]),
                                                mp_u64(11),
                                            ]),
                                        ]),
                                    ),
                                    (
                                        mp_str("q"),
                                        mp_array(&[mp_map(&[
                                            (mp_str("t"), mp_str(t1)),
                                            (
                                                mp_str("k"),
                                                mp_map(&[
                                                    (mp_str("r"), mp_u64(4)),
                                                    (mp_str("o"), mp_u64(6)),
                                                ]),
                                            ),
                                        ])]),
                                    ),
                                    (mp_str("z"), mp_u64(7)),
                                    (
                                        mp_str("s"),
                                        mp_map(&[
                                            (mp_str("s"), mp_u64(60)),
                                            (mp_str("n"), mp_u64(3)),
                                        ]),
                                    ),
                                ]),
                            ]),
                        ]),
                    )]),
                    mp_map(&[(
                        mp_str("levels"),
                        mp_array(&[mp_array(&[
                            mp_i64(127),
                            mp_map(&[(
                                mp_str("s"),
                                mp_map(&[(mp_str("s"), mp_u64(90)), (mp_str("n"), mp_u64(1))]),
                            )]),
                        ])]),
                    )]),
                ]),
            ),
            (
                mp_str("oid_to_key"),
                mp_array(&[
                    mp_array(&[mp_u64(9), mp_u64(0)]),
                    mp_array(&[mp_u64(2), mp_u64(1)]),
                ]),
            ),
            (
                mp_str("cloid_tracker"),
                mp_map(&[(
                    mp_str("user_trackers"),
                    mp_array(&[mp_array(&[
                        mp_addr(&a1),
                        mp_map(&[
                            (
                                mp_str("o"),
                                mp_array(&[
                                    mp_array(&[mp_u64(9), mp_cloid(&cloid1)]),
                                    mp_array(&[mp_u64(2), mp_cloid(&cloid2)]),
                                ]),
                            ),
                            (
                                mp_str("c"),
                                mp_array(&[
                                    mp_array(&[mp_cloid(&cloid1), mp_u64(9)]),
                                    mp_array(&[mp_cloid(&cloid2), mp_u64(2)]),
                                ]),
                            ),
                        ]),
                    ])]),
                )]),
            ),
            (
                mp_str("bod"),
                mp_map(&[
                    (
                        mp_str("e"),
                        mp_array(&[
                            mp_map(&[(
                                mp_str("o"),
                                mp_map(&[
                                    (mp_str("p"), mp_u64(0)),
                                    (mp_str("n"), mp_u64(1)),
                                    (mp_str("i"), mp_bool(true)),
                                    (mp_str("r"), mp_u64(25)),
                                    (mp_str("O"), mp_u64(50)),
                                    (mp_str("P"), mp_u64(777)),
                                    (mp_str("u"), mp_addr(&a1)),
                                    (mp_str("t"), mp_str("Gtc")),
                                    (mp_str("c"), core_full),
                                    (mp_str("o"), mp_u64(9)),
                                ]),
                            )]),
                            mp_map(&[(
                                mp_str("o"),
                                mp_map(&[
                                    (mp_str("u"), mp_addr(&a2)),
                                    (mp_str("t"), mp_nil()),
                                    (mp_str("c"), core_min.clone()),
                                    (mp_str("o"), mp_u64(2)),
                                ]),
                            )]),
                            mp_map(&[(mp_str("v"), mp_u64(5))]),
                        ]),
                    ),
                    (mp_str("l"), mp_u64(2)),
                    (mp_str("n"), mp_u64(3)),
                ]),
            ),
            (mp_str("asset"), mp_u64(asset)),
            (
                mp_str("user_states"),
                mp_map(&[(
                    mp_addr(&a1),
                    mp_map(&[
                        (mp_str("b"), mp_array(&[mp_u64(0), mp_u64(2)])),
                        (mp_str("r"), mp_array(&[mp_u64(9), mp_u64(2)])),
                        (
                            mp_str("U"),
                            mp_map(&[
                                (mp_u64(3), mp_map(&[(mp_str("s"), trig_tp.clone())])),
                                (
                                    mp_u64(4),
                                    mp_map(&[(
                                        mp_str("t"),
                                        mp_map(&[
                                            (mp_str("a"), mp_u64(40)),
                                            (mp_str("b"), mp_u64(50)),
                                            (mp_str("c"), core_min.clone()),
                                            (mp_str("r"), mp_map(&[(mp_str("Pct"), mp_u64(13))])),
                                        ]),
                                    )]),
                                ),
                                (
                                    mp_u64(6),
                                    mp_map(&[(
                                        mp_str("t"),
                                        mp_map(&[
                                            (mp_str("c"), core_min),
                                            (mp_str("r"), mp_map(&[(mp_str("Px"), mp_u64(7))])),
                                        ]),
                                    )]),
                                ),
                                (mp_u64(9), mp_map(&[(mp_str("s"), trig_sl.clone())])),
                            ]),
                        ),
                        (
                            mp_str("u"),
                            mp_array(&[
                                mp_array(&[mp_u64(3), trig_tp]),
                                mp_array(&[mp_u64(9), trig_sl]),
                            ]),
                        ),
                    ]),
                )]),
            ),
            (mp_str("last_trade_px"), mp_u64(65535)),
            (mp_str("total_sz"), mp_u64(128)),
        ])
    };
    let build_empty_book_rmp = |asset: u64| {
        mp_map(&[
            (
                mp_str("halfs"),
                mp_array(&[
                    mp_map(&[(mp_str("levels"), mp_array(&[]))]),
                    mp_map(&[(mp_str("levels"), mp_array(&[]))]),
                ]),
            ),
            (mp_str("oid_to_key"), mp_array(&[])),
            (
                mp_str("cloid_tracker"),
                mp_map(&[(mp_str("user_trackers"), mp_array(&[]))]),
            ),
            (
                mp_str("bod"),
                mp_map(&[
                    (mp_str("e"), mp_array(&[])),
                    (mp_str("l"), mp_u64(0)),
                    (mp_str("n"), mp_u64(0)),
                ]),
            ),
            (mp_str("asset"), mp_u64(asset)),
            (mp_str("user_states"), mp_map(&[])),
            (mp_str("last_trade_px"), mp_u64(1)),
            (mp_str("total_sz"), mp_u64(0)),
        ])
    };

    let spot_books_rmp = mp_array(&[build_full_book_rmp(256), build_empty_book_rmp(512)]);
    let perp_dexs_rmp = mp_array(&[
        mp_map(&[
            (mp_str("books"), mp_array(&[build_full_book_rmp(10)])),
            (
                mp_str("funding_tracker"),
                mp_map(&[
                    (
                        mp_str("asset_to_premiums"),
                        mp_map(&[
                            (
                                mp_u64(1),
                                mp_array(&[mp_f64_bits(f_one_five), mp_f64_bits(f_neg_zero)]),
                            ),
                            (mp_u64(3), mp_array(&[])),
                        ]),
                    ),
                    (
                        mp_str("override_impact_usd"),
                        mp_array(&[
                            mp_array(&[mp_u64(3), mp_u64(0x1234)]),
                            mp_array(&[mp_u64(1), mp_u64(0)]),
                        ]),
                    ),
                    (mp_str("default_clamp"), mp_f64_bits(f_neg_zero)),
                    (mp_str("default_impact_usd"), mp_u64(100_000)),
                    (mp_str("hl_only_perps"), mp_array(&[mp_u64(1), mp_u64(3)])),
                    (mp_str("use_binance_formula"), mp_bool(true)),
                    (
                        mp_str("perp_to_funding_multiplier"),
                        mp_array(&[mp_array(&[mp_u64(3), mp_f64_bits(f_one_five)])]),
                    ),
                    (
                        mp_str("perp_to_funding_interest_rate"),
                        mp_array(&[mp_array(&[mp_u64(1), mp_f64_bits(f_half)])]),
                    ),
                    (
                        mp_str("perp_to_funding_clamp"),
                        mp_array(&[mp_array(&[mp_u64(2), mp_f64_bits(f_one_five)])]),
                    ),
                ]),
            ),
            (
                mp_str("twap_tracker"),
                mp_map(&[
                    (
                        mp_str("running_heap"),
                        mp_array(&[mp_map(&[
                            (mp_str("next_slice_time"), mp_str(t1)),
                            (mp_str("user"), mp_addr(&a1)),
                            (mp_str("twap_id"), mp_u64(7)),
                        ])]),
                    ),
                    (
                        mp_str("user_to_id_to_state"),
                        mp_map(&[(
                            mp_addr(&a1),
                            mp_map(&[(
                                mp_u64(7),
                                mp_map(&[
                                    (mp_str("u"), mp_addr(&a1)),
                                    (
                                        mp_str("s"),
                                        mp_map(&[
                                            (mp_str("r"), mp_bool(true)),
                                            (mp_str("R"), mp_bool(false)),
                                            (mp_str("a"), mp_u64(10)),
                                            (mp_str("s"), mp_str("B")),
                                            (mp_str("z"), mp_u64(500)),
                                            (mp_str("d"), mp_u64(300)),
                                            (mp_str("sp"), mp_u64(9999)),
                                        ]),
                                    ),
                                    (mp_str("t"), mp_u64(12)),
                                    (mp_str("n"), mp_str(t2)),
                                    (mp_str("e"), mp_u64(100)),
                                    (mp_str("E"), mp_u64(200)),
                                    (mp_str("S"), mp_u64(3)),
                                ]),
                            )]),
                        )]),
                    ),
                    (
                        mp_str("user_to_id_to_waiting"),
                        mp_map(&[(
                            mp_addr(&a2),
                            mp_map(&[(
                                mp_u64(8),
                                mp_map(&[
                                    (mp_str("u"), mp_addr(&a2)),
                                    (
                                        mp_str("t"),
                                        mp_map(&[
                                            (mp_str("a"), mp_bool(true)),
                                            (mp_str("p"), mp_u64(4200)),
                                        ]),
                                    ),
                                    (
                                        mp_str("s"),
                                        mp_map(&[
                                            (mp_str("a"), mp_u64(10)),
                                            (mp_str("s"), mp_str("A")),
                                            (mp_str("z"), mp_u64(250)),
                                            (mp_str("d"), mp_u64(600)),
                                            (mp_str("sp"), mp_nil()),
                                        ]),
                                    ),
                                    (mp_str("T"), mp_u64(55)),
                                ]),
                            )]),
                        )]),
                    ),
                ]),
            ),
            (
                mp_str("perp_to_annotation"),
                mp_map(&[
                    (
                        mp_u64(1),
                        mp_map(&[
                            (mp_str("l"), mp_str(t1)),
                            (mp_str("c"), mp_str("Dex")),
                            (mp_str("d"), mp_str("desc1")),
                            (mp_str("n"), mp_str("BTC-PERP")),
                            (mp_str("k"), mp_array(&[mp_str("one"), mp_str("two")])),
                        ]),
                    ),
                    (mp_u64(3), mp_map(&[(mp_str("c"), mp_str("Alt"))])),
                ]),
            ),
        ]),
        mp_map(&[
            (mp_str("books"), mp_array(&[])),
            (
                mp_str("funding_tracker"),
                mp_map(&[
                    (mp_str("asset_to_premiums"), mp_map(&[])),
                    (mp_str("override_impact_usd"), mp_array(&[])),
                    (mp_str("default_clamp"), mp_f64_bits(f_half)),
                    (mp_str("default_impact_usd"), mp_u64(50_000)),
                    (mp_str("hl_only_perps"), mp_array(&[])),
                    (mp_str("use_binance_formula"), mp_bool(false)),
                    (mp_str("perp_to_funding_multiplier"), mp_array(&[])),
                    (mp_str("perp_to_funding_interest_rate"), mp_array(&[])),
                    (mp_str("perp_to_funding_clamp"), mp_array(&[])),
                ]),
            ),
            (
                mp_str("twap_tracker"),
                mp_map(&[
                    (mp_str("running_heap"), mp_array(&[])),
                    (mp_str("user_to_id_to_state"), mp_map(&[])),
                    (mp_str("user_to_id_to_waiting"), mp_map(&[])),
                ]),
            ),
            (
                mp_str("perp_to_annotation"),
                mp_map(&[(
                    mp_u64(0),
                    mp_map(&[(mp_str("d"), mp_str("second")), (mp_str("n"), mp_str(""))]),
                )]),
            ),
        ]),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    state.exchange.fields[8] = None;
    state.exchange.fields[10] = None;
    state.exchange.fields[32] = None;
    state.exchange.fields[39] = None;
    state.exchange.fields[41] = None;
    for child in [1usize, 2, 3, 4, 7, 8, 10, 11, 12, 15] {
        state.locus.fields[child] = None;
    }
    state.exchange.fields[1] = Some(&perp_dexs_rmp);
    state.exchange.fields[2] = Some(&spot_books_rmp);
    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();

    // Materialize matching compact #115 Exchange image at +0x3ac0 (slot 1) & +0x3ad8 (slot 2).
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);
    let mut allocs = BTreeMap::new();

    let build_core_bytes = |full: bool, allocs: &mut BTreeMap<u64, Vec<u8>>| -> [u8; 184] {
        let mut c = [0u8; 184];
        if full {
            write_u32(&mut c, 0x00, 1);
            write_word(&mut c, 0x08, 50);
            write_u32(&mut c, 0x10, 1);
            write_word(&mut c, 0x18, 77);
            write_u32(&mut c, 0x20, 1);
            write_word(&mut c, 0x28, 88);
            let mut ch = Vec::new();
            ch.extend_from_slice(&101u64.to_le_bytes());
            ch.extend_from_slice(&102u64.to_le_bytes());
            let ch_id = push_alloc(allocs, ch);
            write_vec(&mut c, 0x30, ch_id, 2);
            write_word(&mut c, 0x48, 9);
            write_word(&mut c, 0x50, 42);
            let mut sh = vec![0u8; 32];
            write_word(&mut sh, 0, 500);
            sh[8..28].copy_from_slice(&a4);
            let sh_id = push_alloc(allocs, sh);
            write_vec(&mut c, 0x58, sh_id, 1);
            write_word(&mut c, 0x58 + 0x18, 15);
            c[0x58 + 0x20..0x58 + 0x34].copy_from_slice(&a3);
            write_word(&mut c, 0x90, 65536);
            write_word(&mut c, 0x98, 999);
            c[0xa0] = 1;
            c[0xa1] = 1;
            c[0xa2..0xb2].copy_from_slice(&cloid1);
            c[0xb2] = 0;
        } else {
            write_word(&mut c, 0x58, 1u64 << 63);
            write_word(&mut c, 0x90, 200);
            c[0xb2] = 1;
        }
        c
    };

    let build_full_book_bytes = |asset: u64, allocs: &mut BTreeMap<u64, Vec<u8>>| -> [u8; 288] {
        let mut b = [0u8; 288];
        let mut o2k = vec![0u8; 48];
        write_word(&mut o2k, 8, 9);
        write_word(&mut o2k, 16, 0);
        write_word(&mut o2k, 24 + 8, 2);
        write_word(&mut o2k, 24 + 16, 1);
        let o2k_id = push_alloc(allocs, o2k);
        write_dense(&mut b, 0, o2k_id, 2);

        let mut o2c = vec![0u8; 64];
        o2c[0..16].copy_from_slice(&cloid1);
        write_word(&mut o2c, 24, 9);
        o2c[32..48].copy_from_slice(&cloid2);
        write_word(&mut o2c, 32 + 24, 2);
        let o2c_id = push_alloc(allocs, o2c);
        let mut c2o = vec![0u8; 64];
        c2o[0..16].copy_from_slice(&cloid1);
        write_word(&mut c2o, 24, 9);
        c2o[32..48].copy_from_slice(&cloid2);
        write_word(&mut c2o, 32 + 24, 2);
        let c2o_id = push_alloc(allocs, c2o);
        let mut ct_row = vec![0u8; 160];
        write_dense(&mut ct_row, 0, o2c_id, 2);
        write_dense(&mut ct_row, 56, c2o_id, 2);
        ct_row[136..156].copy_from_slice(&a1);
        let ct_id = push_alloc(allocs, ct_row);
        write_dense(&mut b, 56, ct_id, 1);

        let mut bod = vec![0u8; 3 * 272];
        {
            let e = &mut bod[0..272];
            write_u32(e, 0x00, 1);
            write_word(e, 0x08, 0);
            write_u32(e, 0x10, 1);
            write_word(e, 0x18, 1);
            let core = build_core_bytes(true, allocs);
            e[0x20..0xd8].copy_from_slice(&core);
            write_u32(e, 0xd8, 1);
            write_u32(e, 0xdc, 777);
            write_word(e, 0xe0, 25);
            write_word(e, 0xe8, 50);
            write_word(e, 0xf0, 9);
            e[0xf8..0x10c].copy_from_slice(&a1);
            e[0x10c] = 1;
            e[0x10d] = 2;
        }
        {
            let e = &mut bod[272..544];
            let core = build_core_bytes(false, allocs);
            e[0x20..0xd8].copy_from_slice(&core);
            write_word(e, 0xf0, 2);
            e[0xf8..0x10c].copy_from_slice(&a2);
            e[0x10d] = 5;
        }
        {
            let e = &mut bod[544..816];
            write_u32(e, 0x00, 2);
            write_word(e, 0x08, 5);
        }
        let bod_id = push_alloc(allocs, bod);
        write_vec(&mut b, 128, bod_id, 3);
        write_word(&mut b, 152, 2);
        write_word(&mut b, 160, 3);

        let mut lv0 = vec![0u8; 2 * 136];
        lv0[0..8].copy_from_slice(&(-3i64).to_le_bytes());
        write_word(&mut lv0, 8 + 112, 30);
        write_word(&mut lv0, 8 + 120, 1);
        {
            let row = &mut lv0[136..272];
            row[0..8].copy_from_slice(&(-2i64).to_le_bytes());
            let lv = &mut row[8..136];
            write_u32(lv, 0, 1);
            write_word(lv, 8, 0);
            write_u32(lv, 16, 1);
            write_word(lv, 24, 2);
            write_u32(lv, 32, 1);
            write_word(lv, 40, 7);
            let mut q = vec![0u8; 32];
            write_word(&mut q, 0, 6);
            write_u32(&mut q, 8, 4);
            write_time(&mut q, 16, t1);
            let q_id = push_alloc(allocs, q);
            write_ring_header(lv, 48, 1, q_id, 0, 1);
            let mut pr = vec![0u8; 48];
            write_word(&mut pr, 0, 6);
            write_u32(&mut pr, 8, 4);
            write_word(&mut pr, 16, 10);
            write_word(&mut pr, 24, 9);
            write_u32(&mut pr, 24 + 8, 3);
            write_word(&mut pr, 24 + 16, 11);
            let pr_id = push_alloc(allocs, pr);
            write_ring_header(lv, 80, 2, pr_id, 0, 2);
            write_word(lv, 112, 60);
            write_word(lv, 120, 3);
        }
        let lv0_id = push_alloc(allocs, lv0);
        write_ring_header(&mut b, 168, 2, lv0_id, 0, 2);

        let mut lv1 = vec![0u8; 136];
        lv1[0..8].copy_from_slice(&127i64.to_le_bytes());
        write_word(&mut lv1, 8 + 112, 90);
        write_word(&mut lv1, 8 + 120, 1);
        let lv1_id = push_alloc(allocs, lv1);
        write_ring_header(&mut b, 200, 1, lv1_id, 0, 1);

        let mut us = vec![0u8; 112];
        us[0..20].copy_from_slice(&a1);
        let mut ro = Vec::new();
        ro.extend_from_slice(&9u64.to_le_bytes());
        ro.extend_from_slice(&2u64.to_le_bytes());
        let ro_id = push_alloc(allocs, ro);
        write_ring_header(&mut us, 24, 2, ro_id, 0, 2);
        let core_min_b = build_core_bytes(false, allocs);
        let mut untr = vec![0u8; 4 * 224];
        {
            let r = &mut untr[0..224];
            write_word(r, 0, 3);
            let v = &mut r[8..224];
            write_u32(v, 0, 2);
            v[8..8 + 184].copy_from_slice(&core_min_b);
            write_word(v, 8 + 0xb8, 900);
            v[8 + 0xc0] = 0;
            v[8 + 0xc1] = 0;
        }
        {
            let r = &mut untr[224..448];
            write_word(r, 0, 4);
            let v = &mut r[8..224];
            v[0..184].copy_from_slice(&core_min_b);
            write_u32(v, 0xb8, 0);
            write_word(v, 0xc0, 13);
            write_word(v, 0xc8, 40);
            write_word(v, 0xd0, 50);
        }
        {
            let r = &mut untr[448..672];
            write_word(r, 0, 6);
            let v = &mut r[8..224];
            v[0..184].copy_from_slice(&core_min_b);
            write_u32(v, 0xb8, 1);
            write_word(v, 0xc0, 7);
            write_word(v, 0xc8, 0);
            write_word(v, 0xd0, 0);
        }
        {
            let r = &mut untr[672..896];
            write_word(r, 0, 9);
            let v = &mut r[8..224];
            write_u32(v, 0, 2);
            v[8..8 + 184].copy_from_slice(&core_min_b);
            write_word(v, 8 + 0xb8, 800);
            v[8 + 0xc0] = 1;
            v[8 + 0xc1] = 1;
        }
        let untr_id = push_alloc(allocs, untr);
        write_ring_header(&mut us, 56, 4, untr_id, 0, 4);
        write_u64_set(&mut us, 88, &[0, 2], allocs);
        let us_id = push_alloc(allocs, us);
        write_ring_header(&mut b, 232, 1, us_id, 0, 1);

        write_word(&mut b, 264, 65535);
        write_word(&mut b, 272, asset);
        write_word(&mut b, 280, 128);
        b
    };

    let mut spot_vec = Vec::with_capacity(2 * 288);
    spot_vec.extend_from_slice(&build_full_book_bytes(256, &mut allocs));
    let mut empty_b = [0u8; 288];
    write_word(&mut empty_b, 264, 1);
    write_word(&mut empty_b, 272, 512);
    spot_vec.extend_from_slice(&empty_b);
    let spot_vec_id = push_alloc(&mut allocs, spot_vec);
    write_vec(&mut image, 0x3ad8, spot_vec_id, 2);

    let mut dexes = vec![0u8; 2 * 512];
    {
        let d = &mut dexes[0..512];
        let b0 = build_full_book_bytes(10, &mut allocs).to_vec();
        let b0_id = push_alloc(&mut allocs, b0);
        write_vec(d, 0, b0_id, 1);

        let ft = &mut d[24..392];
        let mut ov = vec![0u8; 48];
        write_word(&mut ov, 8, 3);
        write_word(&mut ov, 16, 0x1234);
        write_word(&mut ov, 24 + 8, 1);
        write_word(&mut ov, 24 + 16, 0);
        let ov_id = push_alloc(&mut allocs, ov);
        write_dense(ft, 0, ov_id, 2);

        let mut mult = vec![0u8; 24];
        write_word(&mut mult, 8, 3);
        write_word(&mut mult, 16, f_one_five);
        let mult_id = push_alloc(&mut allocs, mult);
        write_dense(ft, 72, mult_id, 1);

        let mut ir = vec![0u8; 24];
        write_word(&mut ir, 8, 1);
        write_word(&mut ir, 16, f_half);
        let ir_id = push_alloc(&mut allocs, ir);
        write_dense(ft, 144, ir_id, 1);

        let mut cl = vec![0u8; 24];
        write_word(&mut cl, 8, 2);
        write_word(&mut cl, 16, f_one_five);
        let cl_id = push_alloc(&mut allocs, cl);
        write_dense(ft, 216, cl_id, 1);

        let mut p1_vals = Vec::new();
        p1_vals.extend_from_slice(&f_one_five.to_le_bytes());
        p1_vals.extend_from_slice(&f_neg_zero.to_le_bytes());
        let p1_id = push_alloc(&mut allocs, p1_vals);
        let mut ser = vec![0u8; 64];
        write_word(&mut ser, 0, 1);
        write_vec(&mut ser, 8, p1_id, 2);
        write_word(&mut ser, 32, 3);
        let ser_id = push_alloc(&mut allocs, ser);
        write_ring_header(ft, 288, 2, ser_id, 0, 2);

        write_word(ft, 320, f_neg_zero);
        write_word(ft, 328, 100_000);
        write_u64_set(ft, 336, &[1, 3], &mut allocs);
        ft[360] = 1;

        let tt = &mut d[392..480];
        let mut heap = vec![0u8; 40];
        write_word(&mut heap, 0, 7);
        write_time(&mut heap, 8, t1);
        heap[20..40].copy_from_slice(&a1);
        let heap_id = push_alloc(&mut allocs, heap);
        write_vec(tt, 0, heap_id, 1);

        let mut st_row = vec![0u8; 112];
        write_word(&mut st_row, 0, 7);
        let st = &mut st_row[8..112];
        write_word(st, 0, 10);
        write_word(st, 8, 500);
        write_word(st, 16, 300.0_f64.to_bits());
        write_word(st, 24, 9999);
        st[32] = 1;
        st[33] = 0;
        st[34] = 0;
        write_word(st, 40, 12);
        write_word(st, 48, 100);
        write_word(st, 56, 200);
        write_word(st, 64, 3);
        write_time(st, 72, t2);
        st[84..104].copy_from_slice(&a1);
        let st_id = push_alloc(&mut allocs, st_row);
        let mut l_outer = vec![0u8; 56];
        l_outer[0..20].copy_from_slice(&a1);
        write_ring_header(&mut l_outer, 24, 1, st_id, 0, 1);
        let l_outer_id = push_alloc(&mut allocs, l_outer);
        write_ring_header(tt, 24, 1, l_outer_id, 0, 1);

        let mut wt_row = vec![0u8; 96];
        write_word(&mut wt_row, 0, 8);
        let wt = &mut wt_row[8..96];
        write_word(wt, 0, 4200);
        wt[8] = 1;
        write_word(wt, 16, 10);
        write_word(wt, 24, 250);
        write_word(wt, 32, 600.0_f64.to_bits());
        write_word(wt, 40, 0);
        wt[48] = 0;
        wt[49] = 0;
        wt[50] = 1;
        write_word(wt, 56, 55);
        wt[64..84].copy_from_slice(&a2);
        let wt_id = push_alloc(&mut allocs, wt_row);
        let mut r_outer = vec![0u8; 56];
        r_outer[0..20].copy_from_slice(&a2);
        write_ring_header(&mut r_outer, 24, 1, wt_id, 0, 1);
        let r_outer_id = push_alloc(&mut allocs, r_outer);
        write_ring_header(tt, 56, 1, r_outer_id, 0, 1);

        let mut ann = vec![0u8; 2 * 120];
        {
            let r = &mut ann[0..120];
            write_word(r, 0, 1);
            let a = &mut r[8..120];
            write_string_field(a, 0, "Dex", &mut allocs);
            write_string_field(a, 24, "desc1", &mut allocs);
            let mut kws = vec![0u8; 48];
            write_string_field(&mut kws, 0, "one", &mut allocs);
            write_string_field(&mut kws, 24, "two", &mut allocs);
            let kws_id = push_alloc(&mut allocs, kws);
            write_vec(a, 48, kws_id, 2);
            write_string_field(a, 72, "BTC-PERP", &mut allocs);
            write_time(a, 96, t1);
        }
        {
            let r = &mut ann[120..240];
            write_word(r, 0, 3);
            let a = &mut r[8..120];
            write_string_field(a, 0, "Alt", &mut allocs);
            write_word(a, 72, 1u64 << 63);
            write_time(a, 96, "1970-01-01T00:00:00");
        }
        let ann_id = push_alloc(&mut allocs, ann);
        write_ring_header(d, 480, 2, ann_id, 0, 2);
    }
    {
        let d = &mut dexes[512..1024];
        let ft = &mut d[24..392];
        write_word(ft, 320, f_half);
        write_word(ft, 328, 50_000);
        let mut ann = vec![0u8; 120];
        write_word(&mut ann, 0, 0);
        let a = &mut ann[8..120];
        write_string_field(a, 24, "second", &mut allocs);
        write_time(a, 96, "1970-01-01T00:00:00");
        let ann_id = push_alloc(&mut allocs, ann);
        write_ring_header(d, 480, 1, ann_id, 0, 1);
    }
    let dexes_id = push_alloc(&mut allocs, dexes);
    write_vec(&mut image, 0x3ac0, dexes_id, 2);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    for slot in [1usize, 2] {
        let named_slot = named_report.slots().nth(slot).unwrap();
        let compact_slot = compact_report.slots().nth(slot).unwrap();
        assert_eq!(
            named_slot.capture, compact_slot.capture,
            "slot {slot} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_slot.field
        );
        let Some(CaptureSlot::Value(n)) = named_slot.capture else {
            panic!("named slot {slot} missing");
        };
        let Some(CaptureSlot::Value(c)) = compact_slot.capture else {
            panic!("compact slot {slot} missing");
        };
        assert_eq!(
            encode_reduction_node(n).unwrap(),
            encode_reduction_node(c).unwrap(),
            "encoded bytes mismatch on slot {slot}"
        );
    }
}

/// Full populated cross-format parity across Exchange slots 39
/// (`validator_l1_vote_tracker`, all 7 `ValidatorAction` arms + 4 `Outcome`
/// variants + `Quorum::Resolved(Nil)` & `Unresolved`) and 31 (`hyper_evm`,
/// real `#115`-replayed `populated-31.rmp` + paired non-zero 3-lane RocksDB
/// `LtHashes`), verifying exact byte-for-byte parity against the `#115`
/// compact Exchange visitors (`validator_votes.rs` & `hyper_evm.rs`).
#[test]
fn populated_validator_votes_and_hyper_evm_match_compact_exchange_visitors() {
    use node115_abci::lt_hash::LtHashes;

    const HEIGHT: u64 = 115;
    const HYPER_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/populated-31.rmp"
    );
    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let a4 = [0x44u8; 20];
    let t1 = "2025-07-01T00:00:00";
    let t2 = "2025-07-02T12:34:56.789";
    let f_half = 0.5_f64.to_bits();
    let f_quarter = 0.25_f64.to_bits();
    let f_two_thirds = (2.0_f64 / 3.0_f64).to_bits();

    // --- 1. Build rich Slot 39 (`validator_l1_vote_tracker`) in named MessagePack ---
    let make_action_tracker_rmp = |name: &str, resolved: bool, qre: bool, time: &str| {
        let qst = if resolved {
            mp_map(&[(mp_str("Q"), mp_nil())])
        } else {
            mp_str("N")
        };
        let vts = if resolved {
            mp_array(&[mp_array(&[
                mp_nil(),
                mp_map(&[
                    (mp_str("vks"), mp_map(&[(mp_addr(&a1), mp_nil())])),
                    (mp_str("hvs"), mp_map(&[(mp_addr(&a2), mp_nil())])),
                ]),
            ])])
        } else {
            mp_array(&[])
        };
        mp_map(&[
            (mp_str("eti"), mp_str(time)),
            (
                mp_str("vtr"),
                mp_map(&[
                    (mp_str("name"), mp_str(name)),
                    (
                        mp_str("hsc"),
                        mp_map(&[
                            (mp_str("q"), mp_f64_bits(f_two_thirds)),
                            (mp_str("i"), mp_f64_bits(f_quarter)),
                        ]),
                    ),
                    (
                        mp_str("i"),
                        mp_array(&[mp_array(&[
                            mp_nil(),
                            mp_map(&[(mp_str("qst"), qst), (mp_str("vts"), vts)]),
                        ])]),
                    ),
                ]),
            ),
            (mp_str("qre"), mp_bool(qre)),
            (
                mp_str("sta"),
                mp_map(&[
                    (mp_str("vas"), mp_map(&[(mp_addr(&a1), mp_u64(1000))])),
                    (mp_str("qsf"), mp_f64_bits(f_half)),
                ]),
            ),
        ])
    };

    let at_res = make_action_tracker_rmp("v-res", true, true, t1);
    let at_unres = make_action_tracker_rmp("v-unres", false, false, t2);
    let v39_rmp = mp_map(&[
        (
            mp_str("prune_bucket_guard"),
            mp_map(&[
                (mp_str("bucket_millis"), mp_u64(5000)),
                (mp_str("last_bucket"), mp_u64(7)),
            ]),
        ),
        (
            mp_str("at2"),
            mp_array(&[
                // Tag 0: D(String)
                mp_array(&[mp_map(&[(mp_str("D"), mp_str("alpha"))]), at_res.clone()]),
                // Tag 1: QuarantineUser((User, bool))
                mp_array(&[
                    mp_map(&[(mp_str("Q"), mp_array(&[mp_addr(&a1), mp_bool(true)]))]),
                    at_unres.clone(),
                ]),
                // Tag 2: CanonicalTokenDeployer((String, User))
                mp_array(&[
                    mp_map(&[(mp_str("C"), mp_array(&[mp_str("HYPE"), mp_addr(&a2)]))]),
                    at_res.clone(),
                ]),
                // Tag 3: DisablePerpDex((String, bool))
                mp_array(&[
                    mp_map(&[(mp_str("P"), mp_array(&[mp_str("dex1"), mp_bool(false)]))]),
                    at_unres.clone(),
                ]),
                // Tag 4: AllowHip3GrowthMode((String, bool))
                mp_array(&[
                    mp_map(&[(mp_str("G"), mp_array(&[mp_str("dex2"), mp_bool(true)]))]),
                    at_res.clone(),
                ]),
                // Tag 5: Outcome::SettleOutcome (V2)
                mp_array(&[
                    mp_map(&[(
                        mp_str("O"),
                        mp_map(&[(
                            mp_str("settleOutcome"),
                            mp_map(&[
                                (mp_str("outcome"), mp_u64(3)),
                                (mp_str("settleFraction"), mp_str("0.5")),
                                (mp_str("details"), mp_str("settled")),
                                (
                                    mp_str("nameAndDescription"),
                                    mp_array(&[mp_str("n1"), mp_str("d1")]),
                                ),
                                (mp_str("sideNames"), mp_array(&[mp_str("Y"), mp_str("N")])),
                            ]),
                        )]),
                    )]),
                    at_res.clone(),
                ]),
                // Tag 5: Outcome::RegisterTemplate (V7)
                mp_array(&[
                    mp_map(&[(
                        mp_str("O"),
                        mp_map(&[(
                            mp_str("registerTemplate"),
                            mp_map(&[
                                (mp_str("id"), mp_str("tpl1")),
                                (
                                    mp_str("role"),
                                    mp_map(&[(
                                        mp_str("standaloneOutcome"),
                                        mp_map(&[(
                                            mp_str("sideNames"),
                                            mp_array(&[mp_str("A"), mp_str("B")]),
                                        )]),
                                    )]),
                                ),
                                (
                                    mp_str("nameAndDescription"),
                                    mp_array(&[mp_str("tn"), mp_str("td")]),
                                ),
                                (mp_str("keywordToHint"), mp_map(&[(mp_str("k1"), mp_str("uInt"))])),
                            ]),
                        )]),
                    )]),
                    at_unres.clone(),
                ]),
                // Tag 5: Outcome::OutcomeFromTemplate (V9)
                mp_array(&[
                    mp_map(&[(
                        mp_str("O"),
                        mp_map(&[(
                            mp_str("registerStandaloneOutcomeFromTemplate"),
                            mp_map(&[
                                (mp_str("id"), mp_str("tpl1")),
                                (mp_str("keywordToValue"), mp_map(&[(mp_str("k1"), mp_str("42"))])),
                                (mp_str("deployerFeeScale"), mp_str("0.1")),
                            ]),
                        )]),
                    )]),
                    at_res.clone(),
                ]),
                // Tag 5: Outcome::SubDeployers (V12)
                mp_array(&[
                    mp_map(&[(
                        mp_str("O"),
                        mp_map(&[(
                            mp_str("setSubDeployers"),
                            mp_array(&[mp_map(&[
                                (mp_str("variant"), mp_str("settleQuestion")),
                                (mp_str("user"), mp_addr(&a3)),
                                (mp_str("allowed"), mp_bool(true)),
                            ])]),
                        )]),
                    )]),
                    at_unres.clone(),
                ]),
                // Tag 6: ModifyAqav2
                mp_array(&[
                    mp_map(&[(
                        mp_str("E"),
                        mp_map(&[
                            (mp_str("token"), mp_u64(99)),
                            (mp_str("technicalStaker"), mp_addr(&a1)),
                            (mp_str("treasuryStaker"), mp_addr(&a2)),
                            (mp_str("treasuryEvmAddress"), mp_addr(&a3)),
                            (mp_str("evmRebalanceContract"), mp_addr(&a4)),
                        ]),
                    )]),
                    at_res,
                ]),
            ]),
        ),
        (mp_str("active"), mp_bool(true)),
        (
            mp_str("hc"),
            mp_map(&[
                (mp_str("q"), mp_f64_bits(f_two_thirds)),
                (mp_str("i"), mp_f64_bits(f_quarter)),
            ]),
        ),
    ]);

    // Non-zero paired RocksDB LtHashes for Slot 31.
    let mut lt_hashes = LtHashes::default();
    lt_hashes.accounts_hash.n_elements = 11;
    lt_hashes.accounts_hash.n_bytes = 512;
    lt_hashes.accounts_hash.hash[0] = 0x11;
    lt_hashes.accounts_hash.hash[2047] = 0x22;
    lt_hashes.contracts_hash.n_elements = 3;
    lt_hashes.contracts_hash.n_bytes = 128;
    lt_hashes.contracts_hash.hash[10] = 0x33;
    lt_hashes.storage_hash.n_elements = 29;
    lt_hashes.storage_hash.n_bytes = 1024;
    lt_hashes.storage_hash.hash[200] = 0x44;

    let mut state = read_state_file(NAMED_RMP).unwrap();
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    state.exchange.fields[1] = None;
    state.exchange.fields[2] = None;
    state.exchange.fields[8] = None;
    state.exchange.fields[10] = None;
    for child in [1usize, 2, 3, 4, 7, 8, 10, 11, 12, 15] {
        state.locus.fields[child] = None;
    }
    state.exchange.fields[31] = Some(HYPER_POP);
    state.exchange.fields[32] = None;
    state.exchange.fields[39] = Some(&v39_rmp);
    state.exchange.fields[41] = None;
    let named_report =
        Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&state, Some(&lt_hashes))
            .unwrap();

    // --- 2. Materialize identical Slots 39 & 31 in #115 compact 0x42c8 image ---
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);
    let mut allocs = BTreeMap::new();
    let next_id = std::cell::Cell::new(80_000u64);
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_vec = |buf: &mut [u8], off: usize, ptr: u64, len: u64| {
        write_word(buf, off, len);
        write_word(buf, off + 8, ptr);
        write_word(buf, off + 16, len);
    };
    let write_str_field =
        |buf: &mut [u8], off: usize, text: &str, allocs: &mut BTreeMap<u64, Vec<u8>>| {
            let ptr = if text.is_empty() {
                0
            } else {
                push_alloc(allocs, text.as_bytes().to_vec())
            };
            write_vec(buf, off, ptr, text.len() as u64);
        };
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let high: u64 = 1 << 63;

    // -- Slot 39 (`validator_l1_vote_tracker` @ +0x4058..+0x40a0) --
    let build_at_val = |name: &str,
                        resolved: bool,
                        qre: bool,
                        time: &str,
                        allocs: &mut BTreeMap<u64, Vec<u8>>|
     -> [u8; 128] {
        let mut val = [0u8; 128];
        write_str_field(&mut val, 0, name, allocs);
        // i ring @ +24 (Groups stride 40: +0 Pairs ring [32B], +32 qst u8)
        let mut g = vec![0u8; 40];
        if resolved {
            let mut p = vec![0u8; 64];
            let vks_id = push_alloc(allocs, a1.to_vec());
            write_ring_header(&mut p, 0, 1, vks_id, 0, 1);
            let hvs_id = push_alloc(allocs, a2.to_vec());
            write_ring_header(&mut p, 32, 1, hvs_id, 0, 1);
            let p_id = push_alloc(allocs, p);
            write_ring_header(&mut g, 0, 1, p_id, 0, 1);
            g[32] = 0; // Resolved(Nil)
        } else {
            g[32] = 1; // Unresolved
        }
        let g_id = push_alloc(allocs, g);
        write_ring_header(&mut val, 24, 1, g_id, 0, 1);
        // hsc @ +56 (q, i)
        write_word(&mut val, 56, f_two_thirds);
        write_word(&mut val, 64, f_quarter);
        // sta.vas @ +72 (Balances stride 32: +0 addr, +24 u64)
        let mut vas = vec![0u8; 32];
        vas[0..20].copy_from_slice(&a1);
        write_word(&mut vas, 24, 1000);
        let vas_id = push_alloc(allocs, vas);
        write_ring_header(&mut val, 72, 1, vas_id, 0, 1);
        write_word(&mut val, 104, f_half);
        write_time(&mut val, 112, time);
        val[124] = u8::from(qre);
        val
    };

    let mut vote_rows = vec![0u8; 10 * 304];
    let mut push_vote = |idx: usize,
                         key: [u8; 176],
                         name: &str,
                         resolved: bool,
                         qre: bool,
                         time: &str,
                         allocs: &mut BTreeMap<u64, Vec<u8>>| {
        let row = &mut vote_rows[idx * 304..(idx + 1) * 304];
        row[0..176].copy_from_slice(&key);
        let val = build_at_val(name, resolved, qre, time, allocs);
        row[176..304].copy_from_slice(&val);
    };
    // 0: D("alpha")
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 13);
        write_str_field(&mut k, 8, "alpha", &mut allocs);
        push_vote(0, k, "v-res", true, true, t1, &mut allocs);
    }
    // 1: Q((a1, true))
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 14);
        k[8] = 1;
        k[9..29].copy_from_slice(&a1);
        push_vote(1, k, "v-unres", false, false, t2, &mut allocs);
    }
    // 2: C(("HYPE", a2))
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 15);
        write_str_field(&mut k, 8, "HYPE", &mut allocs);
        k[32..52].copy_from_slice(&a2);
        push_vote(2, k, "v-res", true, true, t1, &mut allocs);
    }
    // 3: P(("dex1", false))
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 16);
        write_str_field(&mut k, 8, "dex1", &mut allocs);
        k[32] = 0;
        push_vote(3, k, "v-unres", false, false, t2, &mut allocs);
    }
    // 4: G(("dex2", true))
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 17);
        write_str_field(&mut k, 8, "dex2", &mut allocs);
        k[32] = 1;
        push_vote(4, k, "v-res", true, true, t1, &mut allocs);
    }
    // 5: Outcome::SettleOutcome (V2)
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 2);
        write_str_field(&mut k, 8, "0.5", &mut allocs);
        write_str_field(&mut k, 8 + 24, "settled", &mut allocs);
        write_str_field(&mut k, 8 + 48, "n1", &mut allocs);
        write_str_field(&mut k, 8 + 72, "d1", &mut allocs);
        write_str_field(&mut k, 8 + 96, "Y", &mut allocs);
        write_str_field(&mut k, 8 + 120, "N", &mut allocs);
        write_word(&mut k, 8 + 144, 3);
        push_vote(5, k, "v-res", true, true, t1, &mut allocs);
    }
    // 6: Outcome::RegisterTemplate (V7)
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 7);
        write_str_field(&mut k, 8, "tpl1", &mut allocs);
        write_str_field(&mut k, 8 + 24, "tn", &mut allocs);
        write_str_field(&mut k, 8 + 48, "td", &mut allocs);
        // hints (Tags stride 32: +0 str[24], +24 u8 = 5 UInt)
        let mut tg = vec![0u8; 32];
        write_str_field(&mut tg, 0, "k1", &mut allocs);
        tg[24] = 5;
        let tg_id = push_alloc(&mut allocs, tg);
        write_ring_header(&mut k, 8 + 72, 1, tg_id, 0, 1);
        // role @ +8 + 0x68: Choice::Two(["A", "B"])
        write_str_field(&mut k, 8 + 0x68, "A", &mut allocs);
        write_str_field(&mut k, 8 + 0x68 + 24, "B", &mut allocs);
        push_vote(6, k, "v-unres", false, false, t2, &mut allocs);
    }
    // 7: Outcome::OutcomeFromTemplate (V9)
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 9);
        write_str_field(&mut k, 8, "tpl1", &mut allocs);
        write_str_field(&mut k, 8 + 24, "0.1", &mut allocs);
        let mut nm = vec![0u8; 48];
        write_str_field(&mut nm, 0, "k1", &mut allocs);
        write_str_field(&mut nm, 24, "42", &mut allocs);
        let nm_id = push_alloc(&mut allocs, nm);
        write_ring_header(&mut k, 8 + 48, 1, nm_id, 0, 1);
        push_vote(7, k, "v-res", true, true, t1, &mut allocs);
    }
    // 8: Outcome::SubDeployers (V12)
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 12);
        let mut m = vec![0u8; 22];
        m[0] = 1; // allowed
        m[1] = 4; // SettleQuestion
        m[2..22].copy_from_slice(&a3);
        let m_id = push_alloc(&mut allocs, m);
        write_vec(&mut k, 8, m_id, 1);
        push_vote(8, k, "v-unres", false, false, t2, &mut allocs);
    }
    // 9: ModifyAqav2 (tag 6)
    {
        let mut k = [0u8; 176];
        write_word(&mut k, 0, high + 19);
        write_word(&mut k, 8, 99);
        k[16..36].copy_from_slice(&a1);
        k[36..56].copy_from_slice(&a2);
        k[56..76].copy_from_slice(&a3);
        k[76..96].copy_from_slice(&a4);
        push_vote(9, k, "v-res", true, true, t1, &mut allocs);
    }
    let vr_id = push_alloc(&mut allocs, vote_rows);
    let b39 = 0x4058usize;
    write_ring_header(&mut image, b39, 10, vr_id, 0, 10);
    write_word(&mut image, b39 + 32, 5000);
    write_word(&mut image, b39 + 40, 7);
    write_word(&mut image, b39 + 48, f_two_thirds);
    write_word(&mut image, b39 + 56, f_quarter);
    image[b39 + 64] = 1;

    // -- Slot 31 (`hyper_evm` @ +0x1108..+0x37e0) matching `populated-31.rmp` + `lt_hashes` --
    let hbase = 0x1108usize;
    // [0.0] Three 0x810-byte LtHash accumulators at +0xf8, +0xa00, +0x1308
    for (off, acc) in [
        (0xf8usize, &lt_hashes.accounts_hash),
        (0xa00, &lt_hashes.contracts_hash),
        (0x1308, &lt_hashes.storage_hash),
    ] {
        image[hbase + off..hbase + off + 0x800].copy_from_slice(&acc.hash);
        write_word(&mut image, hbase + off + 0x800, acc.n_elements);
        write_word(&mut image, hbase + off + 0x808, acc.n_bytes);
    }
    // [0.1] block_hashes @ +0x1b20 (stride 0x40: +0 LE U256 key, +0x20 BE B256 val)
    let mut bh = vec![0u8; 2 * 0x40];
    write_word(&mut bh, 0, 1);
    bh[0x20..0x40].fill(11);
    write_word(&mut bh, 0x40, 1);
    write_word(&mut bh, 0x48, 1); // 2^64 + 1
    bh[0x60..0x80].fill(12);
    let bh_id = push_alloc(&mut allocs, bh);
    write_ring_header(&mut image, hbase + 0x1b20, 2, bh_id, 0, 2);

    // [1] latest_block2 SealedHeader @ +0x1b40 (cached state 2 + 32B hash at +0x309)
    let hex32 = |s: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    };
    let latest_hash = hex32("e966d2dd0c18926231607b2ae10934d8b67933aa147e5830fa1932203259c812");
    write_word(&mut image, hbase + 0x1b40 + 0x300, 2);
    image[hbase + 0x1b40 + 0x309..hbase + 0x1b40 + 0x329].copy_from_slice(&latest_hash);

    // [2] small_block_context @ +0x1ec8
    let small_hash = hex32("467cc3b52b4f7cce5307dca2b26930b9df059f9ca1bcd0566f84683f237cdeab");
    write_word(&mut image, hbase + 0x1ec8 + 0x300, 2);
    image[hbase + 0x1ec8 + 0x309..hbase + 0x1ec8 + 0x329].copy_from_slice(&small_hash);
    let mut tx_row = vec![0u8; 0x160];
    let tx_clock: [u8; 12] = [0x26, 0x00, 0xfd, 0x00, 0x25, 0x2b, 0x00, 0x00, 0x80, 0x75, 0x69, 0x28];
    tx_row[0..12].copy_from_slice(&tx_clock);
    write_word(&mut tx_row, 0x10, 0); // Legacy tx tag 0
    let tx_hash = hex32("653078a75b9f4d58c81cecd13ab2a22df4361cfedc66fab5e30bded46556daa3");
    tx_row[0x10 + 0xe8..0x10 + 0xe8 + 32].copy_from_slice(&tx_hash);
    // OnceLock state 0 (COMPLETE) at +0x10 + 0xe8 + 0x20 is already 0
    let tx_row_id = push_alloc(&mut allocs, tx_row);
    let mut mp_row = vec![0u8; 0x30];
    mp_row[0..20].fill(2);
    write_vec(&mut mp_row, 0x18, tx_row_id, 1);
    let mp_row_id = push_alloc(&mut allocs, mp_row);
    write_ring_header(&mut image, hbase + 0x1ec8 + 0x378, 1, mp_row_id, 0, 1);
    write_word(&mut image, hbase + 0x1ec8 + 0x378 + 0x20, 1);
    write_word(&mut image, hbase + 0x1ec8 + 0x3a0, 2000);
    write_word(&mut image, hbase + 0x1ec8 + 0x3a8, 3);

    // [3] big_block_context @ +0x2278 (latest_block = None => tag 2 at +0)
    write_u32(&mut image, hbase + 0x2278, 2);
    write_word(&mut image, hbase + 0x2278 + 0x3a0, 60000);
    write_word(&mut image, hbase + 0x2278 + 0x3a8, 4);

    // [4, 7, 10, 14] bools: is_initialized=true, l1_transfers_enabled=false, ul=true, dt=false
    image[hbase + 0x26d0] = 1;
    image[hbase + 0x26d1] = 0;
    image[hbase + 0x26d2] = 1;
    image[hbase + 0x26d3] = 0;

    // [5] l1_to_evm_native_token_queue @ +0x2628 (stride 0x38: +0 wei LE U256, +0x20 user)
    let mut nat = vec![0u8; 2 * 0x38];
    nat[0..32].fill(4);
    nat[0x20..0x34].fill(5);
    write_word(&mut nat, 0x38, 6);
    nat[0x38 + 0x20..0x38 + 0x34].fill(7);
    let nat_id = push_alloc(&mut allocs, nat);
    write_vec(&mut image, hbase + 0x2628, nat_id, 2);

    // [6] l1_to_evm_erc20_queue @ +0x2640 (stride 0xc0)
    let mut erc = vec![0u8; 0xc0];
    erc[0..32].fill(6);
    write_word(&mut erc, 0x20, 2);
    let data_id = push_alloc(&mut allocs, b"abc".to_vec());
    write_vec(&mut erc, 0x28, data_id, 3); // word(+0x28) = cap = 3 != 0 => Some
    erc[0x28 + 0x20..0x28 + 0x40].fill(8);
    write_word(&mut erc, 0x28 + 0x40, 10);
    write_word(&mut erc, 0x28 + 0x48, 11);
    write_u32(&mut erc, 0x28 + 0x50, u32::MAX);
    erc[0x80..0x94].fill(4);
    erc[0x94..0xa8].fill(5);
    erc[0xa8..0xbc].fill(7);
    let erc_id = push_alloc(&mut allocs, erc);
    write_vec(&mut image, hbase + 0x2640, erc_id, 1);

    // [12] ft (VecDeque<0xc0>) @ +0x2658
    let mut ft = vec![0u8; 0xc0];
    ft[0..32].fill(9);
    write_word(&mut ft, 0x20, 3);
    // send_to_evm_data = None => word(+0x28) == 0
    ft[0x80..0x94].fill(7);
    ft[0x94..0xa8].fill(8);
    ft[0xa8..0xbc].fill(10);
    let ft_id = push_alloc(&mut allocs, ft);
    write_ring_header(&mut image, hbase + 0x2658, 1, ft_id, 0, 1);

    // [8] disabled_core_writer_actions @ +0x2698: BTreeSet<(u8, u64)> = {(3, 8), (3, 9), (6, 32)}
    let mut ps_node = vec![0u8; 0xc0];
    for (i, &(b, n)) in [(3u8, 8u64), (3, 9), (6, 32)].iter().enumerate() {
        ps_node[i * 16] = b;
        write_word(&mut ps_node, i * 16 + 8, n);
    }
    ps_node[0xba..0xbc].copy_from_slice(&3u16.to_le_bytes());
    let ps_id = push_alloc(&mut allocs, ps_node);
    write_word(&mut image, hbase + 0x2698, ps_id);
    write_word(&mut image, hbase + 0x2698 + 8, 0);
    write_word(&mut image, hbase + 0x2698 + 16, 3);

    // [9] put @ +0x2678 (stride 0x20: +0 addr 20B, +0x18 u64)
    let mut put = vec![0u8; 0x20];
    put[0..20].fill(3);
    write_word(&mut put, 0x18, 7);
    let put_id = push_alloc(&mut allocs, put);
    write_ring_header(&mut image, hbase + 0x2678, 1, put_id, 0, 1);

    // [11] ub @ +0x26b0 (fill(254))
    image[hbase + 0x26b0..hbase + 0x26d0].fill(254);

    // [13] mrb @ +0x1eb8: Some(9)
    write_u32(&mut image, hbase + 0x1eb8, 1);
    write_word(&mut image, hbase + 0x1eb8 + 8, 9);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    for slot in [31usize, 39] {
        let named_slot = named_report.slots().nth(slot).unwrap();
        let compact_slot = compact_report.slots().nth(slot).unwrap();
        assert_eq!(
            named_slot.capture, compact_slot.capture,
            "slot {slot} ({}) mismatch between named MessagePack and #115 compact visitor",
            named_slot.field
        );
        let Some(CaptureSlot::Value(n)) = named_slot.capture else {
            panic!("named slot {slot} missing");
        };
        let Some(CaptureSlot::Value(c)) = compact_slot.capture else {
            panic!("compact slot {slot} missing");
        };
        assert_eq!(
            encode_reduction_node(n).unwrap(),
            encode_reduction_node(c).unwrap(),
            "encoded bytes mismatch on slot {slot}"
        );
    }
}

/// Full populated cross-format parity for Exchange slot 32 (`vtg`): exercises
/// a resolved candidate + multiple diverse `GlobalAction` map keys (covering
/// `QuarantineUser`, `LowerT`, `DeployGasAuctionChange`, `Bb` `Contract::Rows`,
/// `Dd` `Bole::Testnet`, `Ll` `Outcome::ChangeOutcome`, `Yy(Some(ValidatorAction::D))`,
/// `Fff` `Routing::C`, `Kkk` `Mode::M`, `Qqq` `Some(EscrowLimits)`, and `Ttt`)
/// plus `vks` (`Digest`) & `hvs` (`User`) sets, verifying exact byte-for-byte
/// parity between `from_state_file_extended` and the `#115` compact Exchange
/// visitor (`vtg.rs`).
#[test]
fn populated_vtg_matches_compact_exchange_visitor() {
    const HEIGHT: u64 = 115;
    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let d1 = [0xab_u8; 32];
    let d1_hex = format!("0x{}", "ab".repeat(32));

    let act_quarantine = mp_map(&[(mp_str("A"), mp_array(&[mp_addr(&a1), mp_bool(true)]))]);
    let act_lower_t = mp_str("t");
    let act_auction = mp_map(&[(
        mp_str("F"),
        mp_array(&[
            mp_str("R"),
            mp_map(&[(
                mp_str("E"),
                mp_map(&[
                    (mp_str("d"), mp_u64(60)),
                    (mp_str("s"), mp_u64(100)),
                    (mp_str("i"), mp_u64(5)),
                    (mp_str("m"), mp_u64(999)),
                ]),
            )]),
        ]),
    )]);
    let act_bole_testnet = mp_map(&[(
        mp_str("DD"),
        mp_map(&[(
            mp_str("t"),
            mp_map(&[
                (mp_str("u"), mp_addr(&a2)),
                (
                    mp_str("a"),
                    mp_map(&[
                        (mp_str("operation"), mp_str("repay")),
                        (mp_str("token"), mp_u64(7)),
                        (mp_str("amount"), mp_str("12.5")),
                    ]),
                ),
            ]),
        )]),
    )]);
    let act_outcome = mp_map(&[(
        mp_str("LL"),
        mp_map(&[(
            mp_str("changeOutcomeDescription"),
            mp_map(&[
                (mp_str("outcome"), mp_u64(42)),
                (mp_str("description"), mp_str("updated")),
            ]),
        )]),
    )]);
    let act_yy = mp_map(&[(
        mp_str("YY"),
        mp_map(&[(mp_str("D"), mp_str("inner-d"))]),
    )]);
    let act_fff = mp_map(&[(
        mp_str("fff"),
        mp_map(&[(
            mp_str("c"),
            mp_map(&[(mp_str("i"), mp_u64(3)), (mp_str("a"), mp_u64(4))]),
        )]),
    )]);
    let act_kkk = mp_map(&[(mp_str("kkk"), mp_map(&[(mp_str("m"), mp_u64(77))]))]);
    let act_qqq = mp_map(&[(
        mp_str("qqq"),
        mp_map(&[(mp_str("n"), mp_u64(10)), (mp_str("m"), mp_u64(20))]),
    )]);
    let act_ttt = mp_str("ttt");

    let members_nonempty = mp_map(&[
        (mp_str("vks"), mp_map(&[(mp_str(&d1_hex), mp_nil())])),
        (mp_str("hvs"), mp_map(&[(mp_addr(&a1), mp_nil())])),
    ]);
    let members_empty = mp_map(&[(mp_str("vks"), mp_map(&[])), (mp_str("hvs"), mp_map(&[]))]);

    // Ordered by GlobalAction enum discriminant: 18 (t), 25 (A), 30 (F), 77 (DD), 84 (LL),
    // 94 (YY), 99 (fff), 104 (kkk), 110 (qqq), 113 (ttt).
    let v32_rmp = mp_map(&[
        (mp_str("name"), mp_str("vtg")),
        (mp_str("hsc"), mp_array(&[])),
        (
            mp_str("i"),
            mp_array(&[mp_array(&[
                mp_nil(),
                mp_map(&[
                    (mp_str("qst"), mp_map(&[(mp_str("Q"), act_quarantine.clone())])),
                    (
                        mp_str("vts"),
                        mp_array(&[
                            mp_array(&[act_lower_t, members_empty.clone()]),
                            mp_array(&[act_quarantine, members_nonempty.clone()]),
                            mp_array(&[act_auction, members_empty.clone()]),
                            mp_array(&[act_bole_testnet, members_nonempty.clone()]),
                            mp_array(&[act_outcome, members_empty.clone()]),
                            mp_array(&[act_yy, members_empty.clone()]),
                            mp_array(&[act_fff, members_empty.clone()]),
                            mp_array(&[act_kkk, members_empty.clone()]),
                            mp_array(&[act_qqq, members_empty.clone()]),
                            mp_array(&[act_ttt, members_empty]),
                        ]),
                    ),
                ]),
            ])]),
        ),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    for slot in [1usize, 2, 8, 10, 39, 41] {
        state.exchange.fields[slot] = None;
    }
    for child in [1usize, 2, 3, 4, 7, 8, 10, 11, 12, 15] {
        state.locus.fields[child] = None;
    }
    state.exchange.fields[32] = Some(&v32_rmp);
    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();

    // Materialize matching compact #115 Exchange image at +0x3d40..+0x3d78.
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);
    let mut allocs = BTreeMap::new();
    let next_id = std::cell::Cell::new(90_000u64);
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_vec = |buf: &mut [u8], off: usize, ptr: u64, len: u64| {
        write_word(buf, off, len);
        write_word(buf, off + 8, ptr);
        write_word(buf, off + 16, len);
    };
    let write_str_field =
        |buf: &mut [u8], off: usize, text: &str, allocs: &mut BTreeMap<u64, Vec<u8>>| {
            let ptr = if text.is_empty() {
                0
            } else {
                push_alloc(allocs, text.as_bytes().to_vec())
            };
            write_vec(buf, off, ptr, text.len() as u64);
        };
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let high: u64 = 1 << 63;

    // Build all 10 240-byte P values in exact variant order.
    let p_quarantine = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 25);
        p[8] = 1;
        p[9..29].copy_from_slice(&a1);
        p
    };
    let p_lower_t = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 18);
        p
    };
    let p_auction = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 30);
        // OptionalRecord at +8: s=Some(100), d=Some(60), i=Some(5), m=999
        write_u32(&mut p, 8, 1);
        write_word(&mut p, 8 + 8, 100);
        write_word(&mut p, 8 + 16, 60);
        write_word(&mut p, 8 + 24, 5);
        write_word(&mut p, 8 + 32, 999);
        p[48] = 1; // AuctionName::R
        p
    };
    let p_bole_testnet = {
        let mut p = [0u8; 240];
        // Dataful variant 0x4d (77): word 0 = 2 + 8 = 10 (< 0x14 -> InlineChoice tag 8!)
        write_word(&mut p, 0, 10);
        // Group40 at +8: OptionBytes(amount="12.5") at +0, U64(token=7) at +24, Tag4(repay=2) at +32
        write_str_field(&mut p, 8, "12.5", &mut allocs);
        write_word(&mut p, 8 + 24, 7);
        p[8 + 32] = 2;
        p[48..68].copy_from_slice(&a2);
        p
    };
    let p_outcome = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 84);
        // InnerVote at +8: V4(42, "updated")
        write_word(&mut p, 8, high + 4);
        write_str_field(&mut p, 8 + 8, "updated", &mut allocs);
        write_word(&mut p, 8 + 32, 42);
        p
    };
    let p_yy = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 94);
        // OptionalVote -> OuterVote tag 0 (D("inner-d")) at +8
        write_word(&mut p, 8, high + 13);
        write_str_field(&mut p, 8 + 8, "inner-d", &mut allocs);
        p
    };
    let p_fff = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 99);
        write_u32(&mut p, 8, 1);
        write_word(&mut p, 8 + 8, 3);
        write_word(&mut p, 8 + 16, 4);
        p
    };
    let p_kkk = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 104);
        write_word(&mut p, 8, 3);
        write_word(&mut p, 16, 77);
        p
    };
    let p_qqq = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 110);
        write_word(&mut p, 8, 20); // m (nonzero)
        write_word(&mut p, 16, 10); // n
        p
    };
    let p_ttt = {
        let mut p = [0u8; 240];
        write_word(&mut p, 0, 0x14 + 113);
        p
    };

    let entry_specs = [
        (p_lower_t, false),
        (p_quarantine, true),
        (p_auction, false),
        (p_bole_testnet, true),
        (p_outcome, false),
        (p_yy, false),
        (p_fff, false),
        (p_kkk, false),
        (p_qqq, false),
        (p_ttt, false),
    ];
    let mut entries_buf = vec![0u8; entry_specs.len() * 304];
    for (i, (p, nonempty)) in entry_specs.iter().enumerate() {
        let row = &mut entries_buf[i * 304..(i + 1) * 304];
        row[0..240].copy_from_slice(p);
        if *nonempty {
            let d_id = push_alloc(&mut allocs, d1.to_vec());
            write_ring_header(row, 240, 1, d_id, 0, 1);
            let u_id = push_alloc(&mut allocs, a1.to_vec());
            write_ring_header(row, 272, 1, u_id, 0, 1);
        }
    }
    let entries_id = push_alloc(&mut allocs, entries_buf);

    let mut rec = vec![0u8; 272];
    rec[0..240].copy_from_slice(&p_quarantine);
    write_ring_header(&mut rec, 240, entry_specs.len() as u64, entries_id, 0, entry_specs.len() as u64);
    let rec_id = push_alloc(&mut allocs, rec);

    write_str_field(&mut image, 0x3d40, "vtg", &mut allocs);
    write_ring_header(&mut image, 0x3d40 + 24, 1, rec_id, 0, 1);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    let named_slot = named_report.slots().nth(32).unwrap();
    let compact_slot = compact_report.slots().nth(32).unwrap();
    assert_eq!(
        named_slot.capture, compact_slot.capture,
        "slot 32 (vtg) mismatch between named MessagePack and #115 compact visitor"
    );
    let Some(CaptureSlot::Value(n)) = named_slot.capture else {
        panic!("named slot 32 missing");
    };
    let Some(CaptureSlot::Value(c)) = compact_slot.capture else {
        panic!("compact slot 32 missing");
    };
    assert_eq!(
        encode_reduction_node(n).unwrap(),
        encode_reduction_node(c).unwrap(),
        "encoded bytes mismatch on slot 32"
    );
}

#[test]
fn populated_action_delayer_and_complete_59_of_59_root_match_compact_exchange_visitors() {
    use hl_node::checkpoint_root::MissingRootSlot;
    use node115_abci::lt_hash::LtHashes;

    let a1 = [0x11u8; 20];
    let a2 = [0x22u8; 20];
    let a3 = [0x33u8; 20];
    let b_evm = [0xabu8; 32];
    let cloid_bytes = [0x5au8; 16];
    let cloid_hex = format!(
        "0x{}",
        cloid_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let mut sig_r_be = [0u8; 32];
    sig_r_be[31] = 0x12;
    sig_r_be[30] = 0x34;
    let mut sig_r_le = sig_r_be;
    sig_r_le.reverse();
    let mut sig_s_be = [0u8; 32];
    sig_s_be[31] = 0x56;
    sig_s_be[30] = 0x78;
    let mut sig_s_le = sig_s_be;
    sig_s_le.reverse();
    let mut chain_id_be = [0u8; 32];
    chain_id_be[31] = 0xa4;
    chain_id_be[30] = 0xb1;
    let mut chain_id_le = chain_id_be;
    chain_id_le.reverse();
    let t1 = "2025-02-03T04:05:06.123456789";
    let t2 = "2025-02-03T04:05:07";
    let t3 = "2025-02-04T00:00:00";
    let delay_scale_bits = 1.5f64.to_bits();

    let mp_bin = |b: &[u8]| -> Vec<u8> {
        let mut out = vec![0xc4, b.len() as u8];
        out.extend_from_slice(b);
        out
    };
    let wrap_delayed = |user: &[u8; 20],
                        action: Vec<u8>,
                        height: u64,
                        tx_index: u64,
                        is_frontend: bool,
                        expires_after: Option<u64>,
                        evm_bcast: Option<&[u8; 32]>|
     -> Vec<u8> {
        let bcast = match evm_bcast {
            Some(h) => mp_map(&[(mp_str("Evm"), mp_bin(h))]),
            None => mp_map(&[(mp_str("Broadcaster"), mp_addr(user))]),
        };
        mp_map(&[
            (mp_str("user"), mp_addr(user)),
            (mp_str("action"), action),
            (
                mp_str("id"),
                mp_map(&[
                    (mp_str("height"), mp_u64(height)),
                    (mp_str("tx_index"), mp_u64(tx_index)),
                ]),
            ),
            (mp_str("is_frontend"), mp_bool(is_frontend)),
            (
                mp_str("expires_after"),
                expires_after.map(mp_u64).unwrap_or_else(mp_nil),
            ),
            (mp_str("broadcaster"), bcast),
        ])
    };

    // --- 1. Build rich 17-entry multi-bucket ActionDelayer in named MessagePack ---
    // Covers 15 distinct Action variants & sub-arms across every helper path!
    let act_noop = mp_map(&[(mp_str("type"), mp_str("noop"))]);
    let act_approve_agent = mp_map(&[
        (mp_str("type"), mp_str("approveAgent")),
        (mp_str("signatureChainId"), mp_str("0xb1a4")),
        (mp_str("hyperliquidChain"), mp_str("Mainnet")),
        (mp_str("agentAddress"), mp_addr(&a2)),
        (mp_str("agentName"), mp_str("bot-1")),
        (mp_str("nonce"), mp_u64(77)),
    ]);
    let act_batch_modify = mp_map(&[
        (mp_str("type"), mp_str("batchModify")),
        (
            mp_str("modifies"),
            mp_array(&[
                mp_map(&[
                    (mp_str("oid"), mp_u64(9001)),
                    (
                        mp_str("order"),
                        mp_map(&[
                            (mp_str("a"), mp_u64(3)),
                            (mp_str("b"), mp_bool(true)),
                            (mp_str("p"), mp_str("100.5")),
                            (mp_str("s"), mp_str("2.25")),
                            (mp_str("r"), mp_bool(false)),
                            (
                                mp_str("t"),
                                mp_map(&[(mp_str("limit"), mp_map(&[(mp_str("tif"), mp_str("Alo"))]))]),
                            ),
                            (mp_str("c"), mp_str(&cloid_hex)),
                        ]),
                    ),
                ]),
                mp_map(&[
                    (mp_str("oid"), mp_str(&cloid_hex)),
                    (
                        mp_str("order"),
                        mp_map(&[
                            (mp_str("a"), mp_u64(4)),
                            (mp_str("b"), mp_bool(false)),
                            (mp_str("p"), mp_str("50")),
                            (mp_str("s"), mp_str("1")),
                            (mp_str("r"), mp_bool(true)),
                            (
                                mp_str("t"),
                                mp_map(&[(
                                    mp_str("trigger"),
                                    mp_map(&[
                                        (mp_str("isMarket"), mp_bool(true)),
                                        (mp_str("triggerPx"), mp_str("49.75")),
                                        (mp_str("tpsl"), mp_str("sl")),
                                    ]),
                                )]),
                            ),
                        ]),
                    ),
                ]),
            ]),
        ),
        (mp_str("a"), mp_bool(true)),
    ]);
    let act_cancel = mp_map(&[
        (mp_str("type"), mp_str("cancel")),
        (
            mp_str("cancels"),
            mp_array(&[mp_map(&[(mp_str("a"), mp_u64(5)), (mp_str("o"), mp_u64(42))])]),
        ),
        (mp_str("f"), mp_bool(true)),
    ]);
    let act_cancel_by_cloid = mp_map(&[
        (mp_str("type"), mp_str("cancelByCloid")),
        (
            mp_str("cancels"),
            mp_array(&[mp_map(&[
                (mp_str("asset"), mp_u64(6)),
                (mp_str("cloid"), mp_str(&cloid_hex)),
            ])]),
        ),
    ]);
    let act_liq_cross = mp_map(&[
        (mp_str("type"), mp_str("liquidate")),
        (mp_str("user"), mp_addr(&a1)),
        (mp_str("defaultLiquidator"), mp_addr(&a2)),
        (
            mp_str("request"),
            mp_map(&[(
                mp_str("Cross"),
                mp_map(&[(
                    mp_str("liquidator_to_assets"),
                    mp_map(&[(mp_addr(&a3), mp_array(&[mp_u64(2), mp_u64(7)]))]),
                )]),
            )]),
        ),
    ]);
    let act_liq_iso = mp_map(&[
        (mp_str("type"), mp_str("liquidate")),
        (mp_str("user"), mp_addr(&a2)),
        (mp_str("defaultLiquidator"), mp_addr(&a3)),
        (
            mp_str("request"),
            mp_map(&[(mp_str("Isolated"), mp_map(&[(mp_str("asset"), mp_u64(9))]))]),
        ),
    ]);
    let act_order = mp_map(&[
        (mp_str("type"), mp_str("order")),
        (
            mp_str("orders"),
            mp_array(&[mp_map(&[
                (mp_str("a"), mp_u64(1)),
                (mp_str("b"), mp_bool(true)),
                (mp_str("p"), mp_str("10")),
                (mp_str("s"), mp_str("0.5")),
                (mp_str("r"), mp_bool(false)),
                (
                    mp_str("t"),
                    mp_map(&[(mp_str("limit"), mp_map(&[(mp_str("tif"), mp_str("Gtc"))]))]),
                ),
            ])]),
        ),
        (mp_str("grouping"), mp_map(&[(mp_str("p"), mp_u64(1234))])),
        (
            mp_str("builder"),
            mp_map(&[
                (mp_str("b"), mp_addr(&a3)),
                (mp_str("f"), mp_u64(15)),
                (
                    mp_str("s"),
                    mp_array(&[mp_map(&[(mp_str("b"), mp_addr(&a2)), (mp_str("s"), mp_u64(5))])]),
                ),
            ]),
        ),
    ]);
    let act_vote_global = mp_map(&[
        (mp_str("type"), mp_str("VoteGlobalAction")),
        (mp_str("b"), mp_u64(88)),
    ]);
    let act_spot_deploy_reg = mp_map(&[
        (mp_str("type"), mp_str("spotDeploy")),
        (
            mp_str("registerToken"),
            mp_map(&[
                (mp_str("name"), mp_str("TOK")),
                (mp_str("szDecimals"), mp_u64(2)),
                (mp_str("weiDecimals"), mp_u64(8)),
            ]),
        ),
    ]);
    let act_spot_deploy_quote = mp_map(&[
        (mp_str("type"), mp_str("spotDeploy")),
        (mp_str("enableQuoteToken"), mp_map(&[(mp_str("token"), mp_u64(12))])),
    ]);
    let act_val_vote = mp_map(&[
        (mp_str("type"), mp_str("validatorL1Vote")),
        (mp_str("D"), mp_str("dex-1")),
    ]);
    let act_multisig = mp_map(&[
        (mp_str("type"), mp_str("multiSig")),
        (mp_str("signatureChainId"), mp_str("0xb1a4")),
        (
            mp_str("signatures"),
            mp_array(&[mp_map(&[
                (mp_str("r"), mp_str("0x3412")),
                (mp_str("s"), mp_str("0x7856")),
                (mp_str("v"), mp_u64(27)),
            ])]),
        ),
        (
            mp_str("payload"),
            mp_map(&[
                (mp_str("multiSigUser"), mp_addr(&a1)),
                (mp_str("outerSigner"), mp_addr(&a2)),
                (mp_str("action"), act_noop.clone()),
            ]),
        ),
    ]);
    let act_csigner_unjail = mp_map(&[
        (mp_str("type"), mp_str("CSignerAction")),
        (mp_str("unjailSelf"), mp_nil()),
    ]);
    let act_csigner_jail = mp_map(&[
        (mp_str("type"), mp_str("CSignerAction")),
        (mp_str("jailSelf"), mp_nil()),
    ]);
    let act_csigner_vote_jail = mp_map(&[
        (mp_str("type"), mp_str("CSignerAction")),
        (
            mp_str("voteJail"),
            mp_map(&[
                (mp_str("signer"), mp_addr(&a3)),
                (mp_str("jail_until"), mp_str(t3)),
            ]),
        ),
    ]);
    let act_perp_halt = mp_map(&[
        (mp_str("type"), mp_str("perpDeploy")),
        (
            mp_str("haltTrading"),
            mp_map(&[(mp_str("coin"), mp_str("BTC")), (mp_str("isHalted"), mp_bool(true))]),
        ),
    ]);
    let act_perp_disable = mp_map(&[
        (mp_str("type"), mp_str("perpDeploy")),
        (mp_str("disableDex"), mp_str("hip3-dex")),
    ]);
    let act_outcome_split = mp_map(&[
        (mp_str("type"), mp_str("userOutcome")),
        (
            mp_str("splitOutcome"),
            mp_map(&[(mp_str("outcome"), mp_u64(5)), (mp_str("amount"), mp_str("10.5"))]),
        ),
    ]);
    let act_outcome_negate = mp_map(&[
        (mp_str("type"), mp_str("userOutcome")),
        (
            mp_str("negateOutcome"),
            mp_map(&[
                (mp_str("question"), mp_u64(9)),
                (mp_str("outcome"), mp_u64(6)),
                (mp_str("amount"), mp_str("3.25")),
            ]),
        ),
    ]);
    let act_activate_od = mp_map(&[
        (mp_str("type"), mp_str("activateOutcomeDeployer")),
        (mp_str("activate"), mp_map(&[(mp_str("venueName"), mp_str("venue-a"))])),
    ]);
    let act_deactivate_od = mp_map(&[
        (mp_str("type"), mp_str("activateOutcomeDeployer")),
        (mp_str("deactivate"), mp_nil()),
    ]);

    let bucket1_rmp = mp_array(&[
        wrap_delayed(&a1, act_noop, 100, 0, false, None, None),
        wrap_delayed(&a2, act_approve_agent, 100, 1, true, Some(5000), Some(&b_evm)),
        wrap_delayed(&a1, act_batch_modify, 100, 2, false, None, None),
        wrap_delayed(&a2, act_cancel, 100, 3, false, Some(6000), None),
        wrap_delayed(&a3, act_cancel_by_cloid, 100, 4, true, None, Some(&b_evm)),
        wrap_delayed(&a1, act_liq_cross, 100, 5, false, None, None),
        wrap_delayed(&a2, act_liq_iso, 100, 6, false, None, None),
        wrap_delayed(&a3, act_order, 100, 7, true, Some(7000), None),
        wrap_delayed(&a1, act_vote_global, 100, 8, false, None, None),
        wrap_delayed(&a2, act_spot_deploy_reg, 100, 9, false, None, None),
        wrap_delayed(&a3, act_spot_deploy_quote, 100, 10, false, None, None),
    ]);
    let bucket2_rmp = mp_array(&[
        wrap_delayed(&a1, act_val_vote, 101, 0, false, None, None),
        wrap_delayed(&a2, act_multisig, 101, 1, true, Some(8000), Some(&b_evm)),
        wrap_delayed(&a1, act_csigner_unjail, 101, 2, false, None, None),
        wrap_delayed(&a2, act_csigner_jail, 101, 3, false, None, None),
        wrap_delayed(&a3, act_csigner_vote_jail, 101, 4, false, None, None),
        wrap_delayed(&a1, act_perp_halt, 101, 5, false, None, None),
        wrap_delayed(&a2, act_perp_disable, 101, 6, false, None, None),
        wrap_delayed(&a3, act_outcome_split, 101, 7, false, None, None),
        wrap_delayed(&a1, act_outcome_negate, 101, 8, false, None, None),
        wrap_delayed(&a2, act_activate_od, 101, 9, false, None, None),
        wrap_delayed(&a3, act_deactivate_od, 101, 10, false, None, None),
    ]);

    let delayer_rmp = mp_map(&[
        (
            mp_str("delayed_actions"),
            mp_array(&[
                mp_array(&[mp_str(t1), bucket1_rmp]),
                mp_array(&[mp_str(t2), bucket2_rmp]),
            ]),
        ),
        (
            mp_str("user_to_n_delayed_actions"),
            mp_map(&[(mp_addr(&a1), mp_u64(8)), (mp_addr(&a2), mp_u64(7))]),
        ),
        (
            mp_str("ldb"),
            mp_map(&[(mp_addr(&a1), mp_str(t1)), (mp_addr(&a3), mp_str(t3))]),
        ),
        (mp_str("n_total_delayed_actions"), mp_u64(22)),
        (mp_str("max_n_delayed_actions"), mp_u64(1000)),
        (mp_str("delay_scale"), mp_f64_bits(delay_scale_bits)),
    ]);

    let mut state = read_state_file(NAMED_RMP).unwrap();
    for slot in EXTENDED_SLOTS {
        state.exchange.fields[slot] = None;
    }
    for slot in [1usize, 2, 8, 10, 32, 39] {
        state.exchange.fields[slot] = None;
    }
    for child in [1usize, 2, 3, 4, 7, 8, 10, 11, 12, 15] {
        state.locus.fields[child] = None;
    }
    state.exchange.fields[41] = Some(&delayer_rmp);
    let named_report = Node115RootReport::from_state_file_extended(&state).unwrap();

    // --- 2. Materialize EXACT SAME ActionDelayer at +0x40c0..+0x4138 in #115 compact image ---
    let mut image = vec![0u8; 0x42c8];
    write_word(&mut image, 0x28, HEIGHT);
    let mut allocs = BTreeMap::new();
    let next_id = std::cell::Cell::new(100_000u64);
    let push_alloc = |allocs: &mut BTreeMap<u64, Vec<u8>>, buf: Vec<u8>| -> u64 {
        let id = next_id.get();
        next_id.set(id + 1);
        allocs.insert(id, buf);
        id
    };
    let write_vec = |buf: &mut [u8], off: usize, ptr: u64, len: u64| {
        write_word(buf, off, len);
        write_word(buf, off + 8, ptr);
        write_word(buf, off + 16, len);
    };
    let write_str_field =
        |buf: &mut [u8], off: usize, s: &str, allocs: &mut BTreeMap<u64, Vec<u8>>| {
            let ptr = if s.is_empty() {
                0
            } else {
                push_alloc(allocs, s.as_bytes().to_vec())
            };
            write_vec(buf, off, ptr, s.len() as u64);
        };
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    let high: u64 = 1 << 63;

    let pack_delayed = |user: &[u8; 20],
                        action: &[u8; 240],
                        height: u64,
                        tx_index: u64,
                        is_frontend: bool,
                        expires_after: Option<u64>,
                        evm_bcast: Option<&[u8; 32]>|
     -> [u8; 328] {
        let mut r = [0u8; 328];
        if let Some(exp) = expires_after {
            write_u32(&mut r, 0, 1);
            write_word(&mut r, 8, exp);
        }
        r[16..256].copy_from_slice(action);
        write_word(&mut r, 256, height);
        write_word(&mut r, 264, tx_index);
        r[272..292].copy_from_slice(user);
        r[292] = u8::from(is_frontend);
        match evm_bcast {
            Some(h) => {
                r[293] = 0;
                r[294..326].copy_from_slice(h);
            }
            None => {
                r[293] = 1;
                r[294..314].copy_from_slice(user);
            }
        }
        r
    };

    // Helper: build 240-byte Action buffers matching action_delayer.rs!
    let c_noop = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86);
        a
    };
    let c_approve_agent = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 1);
        let p = &mut a[8..];
        write_str_field(p, 0, "bot-1", &mut allocs);
        p[24..56].copy_from_slice(&chain_id_le);
        write_word(p, 56, 77);
        p[64..84].copy_from_slice(&a2);
        p[84] = 3; // Mainnet
        a
    };
    let c_batch_modify = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 2);
        let mut mods = vec![0u8; 2 * 80];
        // mod 0: Oid(9001), asset 3, buy=true, px=100.5e8, sz=2.25e8, ro=false, Limit(Alo=0), cloid=Some
        mods[0] = 0;
        write_word(&mut mods, 8, 9001);
        let o0 = &mut mods[24..80];
        o0[0] = 0; // Alo
        o0[9] = 2; // Limit tag
        write_word(o0, 16, 10_050_000_000);
        write_word(o0, 24, 225_000_000);
        write_u32(o0, 32, 3);
        o0[36] = 1;
        o0[37..53].copy_from_slice(&cloid_bytes);
        o0[53] = 1;
        o0[54] = 0;
        // mod 1: Cloid, asset 4, buy=false, px=50e8, sz=1e8, ro=true, Trigger(isMarket=true, 49.75e8, sl=1), cloid=None
        mods[80] = 1;
        mods[81..97].copy_from_slice(&cloid_bytes);
        let o1 = &mut mods[80 + 24..160];
        write_word(o1, 0, 4_975_000_000);
        o1[8] = 1; // is_market
        o1[9] = 1; // sl
        write_word(o1, 16, 5_000_000_000);
        write_word(o1, 24, 100_000_000);
        write_u32(o1, 32, 4);
        o1[36] = 0; // no cloid
        o1[53] = 0;
        o1[54] = 1;
        let ptr = push_alloc(&mut allocs, mods);
        write_vec(&mut a[8..], 0, ptr, 2);
        a[8 + 24] = 1; // a = true
        a
    };
    let c_cancel = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 3);
        let mut items = vec![0u8; 16];
        write_word(&mut items, 0, 42);
        write_u32(&mut items, 8, 5);
        let ptr = push_alloc(&mut allocs, items);
        write_vec(&mut a[8..], 0, ptr, 1);
        a[8 + 24] = 1; // f = true
        a
    };
    let c_cancel_by_cloid = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 4);
        let mut items = vec![0u8; 20];
        items[0..16].copy_from_slice(&cloid_bytes);
        write_u32(&mut items, 16, 6);
        let ptr = push_alloc(&mut allocs, items);
        write_vec(&mut a[8..], 0, ptr, 1);
        a[8 + 24] = 0;
        a
    };
    let c_liq_cross = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 10);
        // Dwords BTreeSet leaf (0x38 bytes): keys 2, 7 at +8, +12; len=2 at +0x36
        let mut dwords_leaf = vec![0u8; 0x38];
        write_u32(&mut dwords_leaf, 8, 2);
        write_u32(&mut dwords_leaf, 12, 7);
        dwords_leaf[0x36..0x38].copy_from_slice(&2u16.to_le_bytes());
        let dwords_id = push_alloc(&mut allocs, dwords_leaf);
        // AddressDwords ring row (48 bytes): a3 at +0..+20, BTreeSet { root, height=0, len=2 } at +24..+48
        let mut map_row = vec![0u8; 48];
        map_row[0..20].copy_from_slice(&a3);
        write_word(&mut map_row, 24, dwords_id);
        write_word(&mut map_row, 32, 0);
        write_word(&mut map_row, 40, 2);
        let map_id = push_alloc(&mut allocs, map_row);
        write_ring_header(&mut a[8..], 0, 1, map_id, 0, 1);
        a[8 + 32..8 + 52].copy_from_slice(&a1);
        a[8 + 52..8 + 72].copy_from_slice(&a2);
        a
    };
    let c_liq_iso = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 10);
        write_word(&mut a[8..], 0, high + 2);
        write_u32(&mut a[8..], 8, 9);
        a[8 + 32..8 + 52].copy_from_slice(&a2);
        a[8 + 52..8 + 72].copy_from_slice(&a3);
        a
    };
    let c_order = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 14);
        let mut ord = vec![0u8; 56];
        ord[0] = 2; // Gtc
        ord[9] = 2; // Limit
        write_word(&mut ord, 16, 1_000_000_000);
        write_word(&mut ord, 24, 50_000_000);
        write_u32(&mut ord, 32, 1);
        ord[36] = 0;
        ord[53] = 1;
        ord[54] = 0;
        let ord_ptr = push_alloc(&mut allocs, ord);
        write_vec(&mut a[8..], 0, ord_ptr, 1);
        // builder at +24: sub_builders Vec<32B> (s at +0, b at +8) + f at +48 + b at +56
        let mut sub = vec![0u8; 32];
        write_word(&mut sub, 0, 5);
        sub[8..28].copy_from_slice(&a2);
        let sub_ptr = push_alloc(&mut allocs, sub);
        write_vec(&mut a[8..], 24, sub_ptr, 1);
        write_word(&mut a[8..], 48, 15);
        a[8 + 56..8 + 76].copy_from_slice(&a3);
        // grouping at +80: Priority(1234) -> tag 3 + u32 1234
        write_u32(&mut a[8..], 80, 3);
        write_u32(&mut a[8..], 84, 1234);
        a
    };
    let c_vote_global = {
        // Variant 20: entire 240 bytes is VTG P (GlobalAction::B = P index 1 => word 0x14 + 1)
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x14 + 1);
        write_word(&mut a, 8, 88);
        a
    };
    let c_spot_deploy_reg = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 27);
        let p = &mut a[8..];
        write_word(p, 0, high); // arm 0
        write_str_field(p, 8, "TOK", &mut allocs);
        p[32] = 2;
        p[33] = 8;
        a
    };
    let c_spot_deploy_quote = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 27);
        let p = &mut a[8..];
        write_word(p, 0, high + 14); // arm 14
        write_word(p, 8, 12);
        a
    };
    let c_val_vote = {
        // Variant 21 (`validatorL1Vote`, OuterVote::D("dex-1") -> high + 13 + str at +8)
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 21);
        let p = &mut a[8..];
        write_word(p, 0, high + 13);
        write_str_field(p, 8, "dex-1", &mut allocs);
        a
    };
    let c_multisig = {
        // Variant 52 (`multiSig`): signatures Vec<72B> at +0, boxed Action ptr at +24,
        // multiSigUser at +32, outerSigner at +52, signatureChainId at +72.
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 52);
        let mut sig = vec![0u8; 72];
        sig[0..32].copy_from_slice(&sig_r_le);
        sig[32..64].copy_from_slice(&sig_s_le);
        sig[64] = 27;
        let sig_ptr = push_alloc(&mut allocs, sig);
        let inner_ptr = push_alloc(&mut allocs, c_noop.to_vec());
        let p = &mut a[8..];
        write_vec(p, 0, sig_ptr, 1);
        write_word(p, 24, inner_ptr);
        p[32..52].copy_from_slice(&a1);
        p[52..72].copy_from_slice(&a2);
        p[72..104].copy_from_slice(&chain_id_le);
        a
    };
    let c_csigner_unjail = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 60);
        a[8] = 0; // UnjailSelf = 0!
        a
    };
    let c_csigner_jail = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 60);
        a[8] = 1; // JailSelf = 1!
        a
    };
    let c_csigner_vote_jail = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 60);
        a[8] = 2; // VoteJail = 2!
        a[9..29].copy_from_slice(&a3);
        write_time(&mut a[8..], 24, t3);
        a
    };
    let c_perp_halt = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 68);
        let p = &mut a[8..];
        p[0] = 3; // HaltTrading = arm 3
        p[1] = 1; // is_halted = true
        write_str_field(p, 8, "BTC", &mut allocs);
        a
    };
    let c_perp_disable = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 68);
        let p = &mut a[8..];
        p[0] = 14; // DisableDex = arm 14
        write_str_field(p, 8, "hip3-dex", &mut allocs);
        a
    };
    let c_outcome_split = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 79);
        let p = &mut a[8..];
        write_word(p, 0, high); // SplitOutcome = arm 0
        write_str_field(p, 8, "10.5", &mut allocs);
        write_word(p, 32, 5);
        a
    };
    let c_outcome_negate = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 79);
        let p = &mut a[8..];
        // NegateOutcome = arm 3: amount str at +0, question at +24, outcome at +32!
        write_str_field(p, 0, "3.25", &mut allocs);
        write_word(p, 24, 9);
        write_word(p, 32, 6);
        a
    };
    let c_activate_od = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 88);
        write_str_field(&mut a[8..], 0, "venue-a", &mut allocs);
        a
    };
    let c_deactivate_od = {
        let mut a = [0u8; 240];
        write_word(&mut a, 0, 0x86 + 88);
        write_word(&mut a[8..], 0, high); // absent = 1<<63
        a
    };

    let b1_rows = [
        pack_delayed(&a1, &c_noop, 100, 0, false, None, None),
        pack_delayed(&a2, &c_approve_agent, 100, 1, true, Some(5000), Some(&b_evm)),
        pack_delayed(&a1, &c_batch_modify, 100, 2, false, None, None),
        pack_delayed(&a2, &c_cancel, 100, 3, false, Some(6000), None),
        pack_delayed(&a3, &c_cancel_by_cloid, 100, 4, true, None, Some(&b_evm)),
        pack_delayed(&a1, &c_liq_cross, 100, 5, false, None, None),
        pack_delayed(&a2, &c_liq_iso, 100, 6, false, None, None),
        pack_delayed(&a3, &c_order, 100, 7, true, Some(7000), None),
        pack_delayed(&a1, &c_vote_global, 100, 8, false, None, None),
        pack_delayed(&a2, &c_spot_deploy_reg, 100, 9, false, None, None),
        pack_delayed(&a3, &c_spot_deploy_quote, 100, 10, false, None, None),
    ];
    let b2_rows = [
        pack_delayed(&a1, &c_val_vote, 101, 0, false, None, None),
        pack_delayed(&a2, &c_multisig, 101, 1, true, Some(8000), Some(&b_evm)),
        pack_delayed(&a1, &c_csigner_unjail, 101, 2, false, None, None),
        pack_delayed(&a2, &c_csigner_jail, 101, 3, false, None, None),
        pack_delayed(&a3, &c_csigner_vote_jail, 101, 4, false, None, None),
        pack_delayed(&a1, &c_perp_halt, 101, 5, false, None, None),
        pack_delayed(&a2, &c_perp_disable, 101, 6, false, None, None),
        pack_delayed(&a3, &c_outcome_split, 101, 7, false, None, None),
        pack_delayed(&a1, &c_outcome_negate, 101, 8, false, None, None),
        pack_delayed(&a2, &c_activate_od, 101, 9, false, None, None),
        pack_delayed(&a3, &c_deactivate_od, 101, 10, false, None, None),
    ];
    let b1_ptr = push_alloc(&mut allocs, b1_rows.concat());
    let b2_ptr = push_alloc(&mut allocs, b2_rows.concat());

    // Schedule ring (stride 40: DateTime at +0..+12, Vec<DelayedAction> at +16..+40)
    let mut sched_buf = vec![0u8; 2 * 40];
    write_time(&mut sched_buf, 0, t1);
    write_vec(&mut sched_buf, 16, b1_ptr, b1_rows.len() as u64);
    write_time(&mut sched_buf, 40, t2);
    write_vec(&mut sched_buf, 40 + 16, b2_ptr, b2_rows.len() as u64);
    let sched_ptr = push_alloc(&mut allocs, sched_buf);
    write_ring_header(&mut image, 0x40c0, 2, sched_ptr, 0, 2);

    // user_to_n_delayed_actions (Balances: stride 32, addr at +0, u64 at +24)
    let mut counts_buf = vec![0u8; 2 * 32];
    counts_buf[0..20].copy_from_slice(&a1);
    write_word(&mut counts_buf, 24, 8);
    counts_buf[32..52].copy_from_slice(&a2);
    write_word(&mut counts_buf, 32 + 24, 7);
    let counts_ptr = push_alloc(&mut allocs, counts_buf);
    write_ring_header(&mut image, 0x40c0 + 32, 2, counts_ptr, 0, 2);

    // ldb (AddressTimes: stride 32, addr at +0, DateTime at +20)
    let mut ldb_buf = vec![0u8; 2 * 32];
    ldb_buf[0..20].copy_from_slice(&a1);
    write_time(&mut ldb_buf, 20, t1);
    ldb_buf[32..52].copy_from_slice(&a3);
    write_time(&mut ldb_buf, 32 + 20, t3);
    let ldb_ptr = push_alloc(&mut allocs, ldb_buf);
    write_ring_header(&mut image, 0x40c0 + 64, 2, ldb_ptr, 0, 2);

    write_word(&mut image, 0x40c0 + 96, 22);
    write_word(&mut image, 0x40c0 + 104, 1000);
    write_word(&mut image, 0x40c0 + 112, delay_scale_bits);

    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    let compact_report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap();

    let named_slot = named_report.slots().nth(41).unwrap();
    let compact_slot = compact_report.slots().nth(41).unwrap();
    assert_eq!(
        named_slot.capture, compact_slot.capture,
        "slot 41 (action_delayer) mismatch between named MessagePack and #115 compact visitor"
    );
    let Some(CaptureSlot::Value(n)) = named_slot.capture else {
        panic!("named slot 41 missing");
    };
    let Some(CaptureSlot::Value(c)) = compact_slot.capture else {
        panic!("compact slot 41 missing");
    };
    assert_eq!(
        encode_reduction_node(n).unwrap(),
        encode_reduction_node(c).unwrap(),
        "encoded bytes mismatch on slot 41"
    );

    // --- 3. COMPLETE 59/59 Exchange + 16/16 Locus -> Node115RootReport::compute_state_root()! ---
    const PERP_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/populated-1.rmp"
    );
    const SPOT_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/populated-2.rmp"
    );
    const BRIDGE2_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/populated-8.rmp"
    );
    const CSTAKING_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/populated-10.rmp"
    );
    const HYPER_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/populated-31.rmp"
    );
    const V32_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-32.rmp"
    );
    const V39_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-39.rmp"
    );
    const DELAYER_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/populated-41.rmp"
    );
    const DELAYER_ALT: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/alternate-41.rmp"
    );
    const CLS_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-populated-1.rmp"
    );
    const SCL_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/locus-populated-2.rmp"
    );
    const FTR_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-3.rmp"
    );
    const BLP_POP: &[u8] = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-8.rmp"
    );
    let empty_map = mp_map(&[]);
    let empty_arr = mp_array(&[]);
    let empty_hl = mp_map(&[(mp_str("spot_to_range"), mp_map(&[]))]);
    let empty_ms = mp_map(&[(mp_str("user_to_multi_sig_signers"), mp_map(&[]))]);
    let empty_v48 = mp_map(&[(
        mp_str("risk_free_rate"),
        mp_map(&[
            (mp_str("v"), mp_map(&[])),
            (mp_str("m"), mp_nil()),
            (
                mp_str("b"),
                mp_map(&[
                    (mp_str("last_bucket"), mp_u64(0)),
                    (mp_str("bucket_millis"), mp_u64(1000)),
                ]),
            ),
        ]),
    )]);
    let empty_agent = mp_map(&[
        (mp_str("user_to_main_agent"), mp_array(&[])),
        (mp_str("user_to_extra_agents"), mp_array(&[])),
        (mp_str("agent_to_user"), mp_array(&[])),
        (mp_str("address_to_nonce_set"), mp_array(&[])),
        (mp_str("user_to_pending_agent_removals"), mp_array(&[])),
    ]);
    let empty_sub = mp_map(&[
        (mp_str("user_to_sub_accounts"), mp_array(&[])),
        (mp_str("sub_account_to_master"), mp_array(&[])),
    ]);
    let empty_staking = mp_map(&[
        (mp_str("epoch_states"), mp_map(&[])),
        (mp_str("active_epoch"), mp_u64(0)),
        (
            mp_str("cur_epoch_state"),
            mp_map(&[
                (mp_str("validator_states"), mp_map(&[])),
                (mp_str("start_time"), mp_str("1970-01-01T00:00:00")),
            ]),
        ),
        (mp_str("cur_epoch"), mp_u64(0)),
        (mp_str("epoch_duration_seconds"), mp_u64(60)),
        (mp_str("allowed_validators"), mp_array(&[])),
    ]);
    let empty_twap = mp_map(&[
        (mp_str("running_heap"), mp_array(&[])),
        (mp_str("user_to_id_to_state"), mp_map(&[])),
        (mp_str("user_to_id_to_waiting"), mp_map(&[])),
    ]);
    let empty_pt = mp_map(&[
        (mp_str("gpa"), mp_nil()),
        (mp_str("gpc"), mp_map(&[(mp_str("gm"), mp_u64(1))])),
        (mp_str("pgp"), mp_array(&[])),
        (
            mp_str("prp"),
            mp_map(&[
                (mp_str("d"), mp_f64_bits(0)),
                (mp_str("D"), mp_f64_bits(0)),
                (mp_str("r"), mp_f64_bits(0)),
                (mp_str("b"), mp_nil()),
                (mp_str("a"), mp_bool(false)),
                (mp_str("A"), mp_nil()),
            ]),
        ),
        (mp_str("mdb"), mp_u64(0)),
    ]);
    let empty_sig = mp_map(&[
        (
            mp_str("tracker"),
            mp_map(&[
                (mp_str("name"), mp_str("lhvt")),
                (
                    mp_str("hsc"),
                    mp_map(&[(mp_str("q"), mp_f64_bits(0)), (mp_str("i"), mp_f64_bits(0))]),
                ),
                (mp_str("i"), mp_map(&[])),
            ]),
        ),
        (mp_str("qrs"), mp_array(&[])),
        (mp_str("highest_quorum_height"), mp_u64(0)),
        (mp_str("htm"), mp_map(&[])),
        (mp_str("adu"), mp_f64_bits(0)),
        (
            mp_str("h"),
            mp_map(&[(mp_str("q"), mp_bool(false)), (mp_str("l"), mp_nil())]),
        ),
    ]);
    let empty_emsc = mp_map(&[
        (mp_str("uta"), mp_map(&[])),
        (
            mp_str("mou"),
            mp_map(&[
                (mp_str("u"), mp_array(&[mp_array(&[]), mp_array(&[]), mp_array(&[])])),
                (mp_str("l"), mp_str("Oracle")),
            ]),
        ),
    ]);
    let empty_lmsc = mp_map(&[
        (mp_str("apw"), mp_f64_bits(0)),
        (mp_str("ape"), mp_bool(false)),
        (mp_str("tse"), mp_bool(false)),
        (mp_str("mts"), mp_u64(0)),
        (mp_str("nts"), mp_u64(0)),
        (mp_str("uts"), mp_map(&[])),
        (mp_str("scri"), mp_bool(false)),
    ]);

    let mut full = read_state_file(NAMED_RMP).unwrap();
    full.exchange.fields[1] = Some(PERP_POP);
    full.exchange.fields[2] = Some(SPOT_POP);
    full.exchange.fields[3] = Some(&empty_agent);
    full.exchange.fields[6] = Some(&empty_sub);
    full.exchange.fields[8] = Some(BRIDGE2_POP);
    full.exchange.fields[9] = Some(&empty_staking);
    full.exchange.fields[10] = Some(CSTAKING_POP);
    full.exchange.fields[18] = Some(&empty_twap);
    full.exchange.fields[19] = Some(&empty_map);
    full.exchange.fields[21] = Some(&empty_map);
    full.exchange.fields[22] = Some(&empty_hl);
    full.exchange.fields[31] = Some(HYPER_POP);
    full.exchange.fields[32] = Some(V32_POP);
    full.exchange.fields[34] = Some(&empty_map);
    full.exchange.fields[35] = Some(&empty_ms);
    full.exchange.fields[36] = Some(&empty_map);
    full.exchange.fields[39] = Some(V39_POP);
    full.exchange.fields[40] = Some(&empty_map);
    full.exchange.fields[41] = Some(DELAYER_POP);
    full.exchange.fields[48] = Some(&empty_v48);
    full.exchange.fields[49] = Some(&empty_map);
    full.exchange.fields[52] = Some(&empty_arr);
    full.exchange.fields[53] = Some(&empty_pt);
    full.exchange.fields[56] = Some(&empty_sig);
    full.exchange.fields[57] = Some(&empty_sig);
    full.exchange.fields[58] = Some(&empty_emsc);
    full.locus.fields[1] = Some(CLS_POP);
    full.locus.fields[2] = Some(SCL_POP);
    full.locus.fields[3] = Some(FTR_POP);
    full.locus.fields[4] = Some(&empty_arr);
    full.locus.fields[7] = Some(&empty_map);
    full.locus.fields[8] = Some(BLP_POP);
    full.locus.fields[10] = Some(&empty_map);
    full.locus.fields[11] = Some(&empty_arr);
    full.locus.fields[12] = Some(&empty_map);
    full.locus.fields[15] = Some(&empty_lmsc);

    // Without paired RocksDB LtHashes, slot 31 stays missing (fail-closed, 58/59).
    let no_evm_report = Node115RootReport::from_state_file_extended(&full).unwrap();
    assert_eq!(no_evm_report.missing_locus_children().count(), 0);
    assert_eq!(no_evm_report.missing_slots().count(), 1);
    assert_eq!(
        no_evm_report.compute_state_root(),
        Err(Node115RootError::MissingSlots(vec![MissingRootSlot {
            index: 31,
            field: "hyper_evm",
        }]))
    );

    // With paired RocksDB LtHashes, ALL 59/59 Exchange slots & 16/16 Locus children
    // are present and compute_state_root() produces the complete #115 BLAKE3 root!
    let mut lt = LtHashes::default();
    lt.accounts_hash.n_elements = 11;
    lt.accounts_hash.n_bytes = 512;
    lt.accounts_hash.hash[0] = 0x55;
    let complete_report =
        Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&full, Some(&lt)).unwrap();
    assert_eq!(complete_report.missing_locus_children().count(), 0);
    assert_eq!(complete_report.missing_slots().count(), 0);
    assert!(
        complete_report.to_string().contains("59/59 slots present"),
        "unexpected report display: {complete_report}"
    );
    let root_a = complete_report
        .compute_state_root()
        .expect("complete 59/59 state root must succeed");
    assert_ne!(root_a, [0u8; 32]);

    // Sensitivity control 1: mutating paired RocksDB LtHashes changes the 59/59 root.
    lt.storage_hash.n_elements = 1;
    let root_b = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&full, Some(&lt))
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_ne!(root_a, root_b);

    // Sensitivity control 2: swapping slot 41 to alternate-41.rmp changes the 59/59 root.
    let mut full_alt = full.clone();
    full_alt.exchange.fields[41] = Some(DELAYER_ALT);
    let root_c =
        Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&full_alt, Some(&lt))
            .unwrap()
            .compute_state_root()
            .unwrap();
    assert_ne!(root_b, root_c);
}
