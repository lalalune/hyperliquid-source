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
    state.exchange.fields[3] = Some(&f3);
    state.exchange.fields[6] = Some(&f6);
    state.exchange.fields[9] = Some(&f9);
    state.exchange.fields[18] = Some(&f18);
    state.exchange.fields[19] = Some(&f19);
    state.exchange.fields[21] = Some(&f21);
    state.exchange.fields[22] = Some(&f22);
    state.exchange.fields[34] = Some(&f34);
    state.exchange.fields[35] = Some(&f35);
    state.exchange.fields[36] = Some(&f36);
    state.exchange.fields[40] = Some(&f40);
    state.exchange.fields[48] = Some(&f48);
    state.exchange.fields[49] = Some(&f49);
    state.exchange.fields[52] = Some(&f52);
    state.exchange.fields[53] = Some(&f53);
    state.exchange.fields[56] = Some(&f56);
    state.exchange.fields[57] = Some(&f57);
    state.exchange.fields[58] = Some(&f58);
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
