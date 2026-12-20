//! Readers for the four nested Clearinghouse row children in `locus_cls`:
//! `[1] user_states` (`+0x60`, `0xe8` B, `0x44fd0f0`), `[2] oracle` (`+0x148`,
//! `0x1b0` B, `0x3918770`), `[9] halted_assets` (`+0x4c8`, `0x18` B,
//! `0x450f8a0`) and `[17] moh` (`+0x378`, `0x130` B, `0x44e7700`), packet
//! RE-009-i11359-compact-locus-cls-full.
use super::locus_ftr::{Allocs, Map, Sink, at, map, word};
use super::locus_scl::{NICHE_NONE, Table, byte_enum, flag, table, tagged_opt, u64_set, vec_visit};
use std::collections::BTreeSet;

/// Row offsets and byte widths for the four nested Clearinghouse children.
pub(super) const USER_STATES: usize = 0x60;
pub(super) const USER_STATES_LEN: usize = 0xe8;
pub(super) const ORACLE: usize = 0x148;
pub(super) const ORACLE_LEN: usize = 0x1b0;
pub(super) const HALTED_ASSETS: usize = 0x4c8;
pub(super) const HALTED_ASSETS_LEN: usize = 0x18;
pub(super) const MOH: usize = 0x378;
pub(super) const MOH_LEN: usize = 0x130;

/// Vector element and heap box sizes inside `oracle` and `moh`.
const ORACLE_TRI_STRIDE: usize = 0x60; // 0x3d6b420 -> 0x3d3eaf0 ([0x20B; 3])
const MOH_BOX_LEN: usize = 0xb0; // 0x3b84b90 (drop 0x44e2e80 frees 0xb0 B)
/// Niche `None` sentinel for `0x4512df0` (`moh` Arm 1 `[8]`): `(1 << 63) + 1`.
const MOH_OPT_NONE: u64 = NICHE_NONE + 1;

/// Five indexed table row geometries (`0x46a*`).
const TBL_US_USERS: Table = Table { stride: 0x98, key_off: 0x80, key_len: 20, val_off: 0x0, val_len: 0x78 }; // 0x46a4e20
const TBL_US_META: Table = Table { stride: 0x70, key_off: 0x58, key_len: 20, val_off: 0x0, val_len: 0x50 }; // 0x46a43e0
const TBL_US_INNER: Table = Table { stride: 0x48, key_off: 0x40, key_len: 8, val_off: 0x0, val_len: 0x38 }; // 0x46a1830
const TBL_MOH_ADDR_UNIT: Table = Table { stride: 0x28, key_off: 0x10, key_len: 20, val_off: 0x8, val_len: 8 }; // 0x46a50c0
const TBL_MOH_U64_ENTRY: Table = Table { stride: 0x30, key_off: 0x28, key_len: 8, val_off: 0x0, val_len: 0x20 }; // 0x46a2f50

/// Ring-or-tree map layouts across `user_states`, `oracle`, and `moh`.
const MAP_U64_POS: Map = Map { stride: 0x48, key: 8, offset: 0x8, slots: (0x2c0, 0x2c8, 0x0, 0x40, 0x322, 0x328) }; // 0x3c4dd30 (iter 0x37c5ba0)
const MAP_DATE_PAIR: Map = Map { stride: 0x18, key: 4, offset: 0x8, slots: (0xb0, 0xb8, 0x0, 0x10, 0xe6, 0xe8) }; // 0x3c65830 (iter 0x37c4c80)
const MAP_U64_QWORD: Map = Map { stride: 0x10, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x60, 0x8, 0xba, 0xc0) }; // 0x3c53b00, 0x3c610f0, 0x3c623b0, 0x3c69800, 0x3c6aad0, 0x3c6b240 (iter 0x37c3750)
const MAP_KEY16_VAL38: Map = Map { stride: 0x48, key: 16, offset: 0x10, slots: (0xb0, 0x0, 0xb8, 0x38, 0x322, 0x328) }; // 0x3c54640 (iter 0x37c9260)
const MAP_ADDR_VAL18: Map = Map { stride: 0x30, key: 20, offset: 0x18, slots: (0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0) }; // 0x3c6cc80 (iter 0x37c3960)
const MAP_ADDR_CLOCK: Map = Map { stride: 0x20, key: 20, offset: 0x14, slots: (0x0, 0x8, 0xe4, 0xc, 0x16a, 0x170) }; // 0x3c68540 (iter 0x37c6000)
const MAP_KEY16_VAL28: Map = Map { stride: 0x38, key: 16, offset: 0x10, slots: (0xb0, 0x0, 0xb8, 0x28, 0x272, 0x278) }; // 0x3c65bf0 (iter 0x37c6590)
const MAP_KEY16_VAL20: Map = Map { stride: 0x30, key: 16, offset: 0x10, slots: (0x210, 0x160, 0x0, 0x20, 0x21a, 0x220) }; // 0x4320520 -> 0x3c66af0 (iter 0x37ce450)
const MAP_U64_PX: Map = Map { stride: 0x38, key: 8, offset: 0x8, slots: (0x210, 0x218, 0x0, 0x30, 0x272, 0x278) }; // 0x3c520c0, 0x3c50e00 (iter 0x37c6220)
const MAP_ADDR_OPT_BOOLS: Map = Map { stride: 0x16, key: 20, offset: 0x14, slots: (0x0, 0x8, 0xe8, 0x2, 0xe6, 0x100) }; // 0x3c4f770 (iter 0x37c8340)
const MAP_ENUM16_SET: Map = Map { stride: 0x20, key: 1, offset: 0x8, slots: (0x0, 0x114, 0x8, 0x18, 0x112, 0x120) }; // 0x47192f0 -> 0x3c62b30 (iter 0x37cd990)

fn dword(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

/// Niche `Option<PackedDateTime>` (`0x15d1540`, `0x4513370`): `u32(+0) == 0` is `None`.
fn opt_time(sink: &mut Sink, path: &[u64], b: &[u8], off: usize) {
    sink.tagged(path, dword(b, off) != 0, |s, q| s.clock(q, b, off));
}

/// `0x46f4560`: reversed `(qword +8, qword +0)` pair.
fn rev_pair(sink: &mut Sink, path: &[u64], b: &[u8], off: usize) {
    sink.qword(&at(path, 0), b, off + 8);
    sink.qword(&at(path, 1), b, off);
}

/// `0x46f4770` / `0x46f48f0`: fixed `[unit; 2]` array (elements -> `[0]`, `2u64` -> `[1]`).
fn unit_array2(sink: &mut Sink, path: &[u64], b: &[u8], off: usize) {
    let ep = at(path, 0);
    sink.unit(&ep, b, off);
    sink.unit(&ep, b, off + 8);
    sink.put(&at(path, 1), &2u64.to_le_bytes());
}

/// `0x44ec8f0`: 64-byte position record inside `user_states[0]`, five lanes.
fn user_position(sink: &mut Sink, path: &[u64], v: &[u8]) -> Option<()> {
    sink.unit(&at(path, 0), v, 0x10); // 0x4306100
    // 0x4307a90: Leverage enum (dword tag 0 -> [0]=u32(+4), [3]=0; tag 1 -> [1]=u32(+4), [2]=unit(+8), [3]=1).
    let lp = at(path, 1);
    match dword(v, 0) {
        0 => {
            sink.put(&at(&lp, 0), &v[4..8]);
            sink.put(&at(&lp, 3), &0u64.to_le_bytes());
        }
        1 => {
            sink.put(&at(&lp, 1), &v[4..8]);
            sink.unit(&at(&lp, 2), v, 8);
            sink.put(&at(&lp, 3), &1u64.to_le_bytes());
        }
        _ => return None,
    }
    sink.put(&at(path, 2), &v[0x38..0x3c]); // 0x43d0cb0 -> 0x141b470
    // 0x44f3c80: three units at +0x18, +0x20, +0x28.
    let tp = at(path, 3);
    for i in 0..3u64 {
        sink.unit(&at(&tp, i), v, 0x18 + 8 * i as usize);
    }
    sink.unit(&at(path, 4), v, 0x30); // 0x46f5490
    Some(())
}

/// `0x3d2ded0`: 120-byte user record inside `user_states[0]` (`0x46a4e20`), six lanes.
fn user_record<'a>(sink: &mut Sink, path: &[u64], u: &[u8], allocations: Allocs<'a>) -> Option<()> {
    sink.unit(&at(path, 0), u, 0x48); // 0x47126a0
    // [1] 0x430a220: Map 0x3c4dd30 (+0x00) and qword (+0x20).
    let p1 = at(path, 1);
    let pm = at(&p1, 0);
    map(sink, &pm, &u[0x0..0x20], &MAP_U64_POS, allocations, |s, k, v| {
        s.put(&at(&pm, 0), k);
        user_position(s, &at(&pm, 1), v)
    })?;
    sink.qword(&at(&p1, 1), u, 0x20);
    // [2] 0x37b9d20 -> 0x3c65830: Date -> (qword, qword).
    let p2 = at(path, 2);
    map(sink, &p2, &u[0x28..0x48], &MAP_DATE_PAIR, allocations, |s, k, v| {
        s.date(&at(&p2, 0), k, 0);
        let vp = at(&p2, 1);
        s.qword(&at(&vp, 0), v, 0);
        s.qword(&at(&vp, 1), v, 8);
        Some(())
    })?;
    sink.clock(&at(path, 3), u, 0x68); // 0x3d5e950
    let p4 = at(path, 4);
    sink.qword(&at(&p4, 0), u, 0x50); // 0x37ba370
    sink.qword(&at(&p4, 1), u, 0x58);
    sink.qword(&at(path, 5), u, 0x60); // 0x459ca80
    Some(())
}

/// `0x4504800`: 56-byte inner table value inside `user_states[4]`, five lanes.
fn user_meta_inner(sink: &mut Sink, path: &[u64], v: &[u8]) -> Option<()> {
    unit_array2(sink, &at(path, 0), v, 0x8); // 0x46f4770
    unit_array2(sink, &at(path, 1), v, 0x18); // 0x46f48f0
    sink.unit(&at(path, 2), v, 0x28); // 0x4306100
    sink.unit(&at(path, 3), v, 0x0); // 0x3f7a840
    sink.put(&at(path, 4), &v[0x30..0x34]); // 0x43084e0 -> 0x141b470
    Some(())
}

/// `[1]` `user_states` (`+0x60`, `0xe8` B, `0x44fd0f0`), six lanes.
pub(super) fn user_states<'a>(
    sink: &mut Sink,
    path: &[u64],
    us: &[u8],
    nodes: Allocs<'a>,
    allocations: Allocs<'a>,
) -> Option<()> {
    table(sink, &at(path, 0), &us[0x0..0x48], &TBL_US_USERS, allocations, |s, vp, v| {
        user_record(s, vp, v, allocations)
    })?;
    sink.address_set(&at(path, 1), &us[0xb0..0xc8], nodes)?;
    flag(sink, &at(path, 2), us[0xe0])?;
    let p3 = at(path, 3);
    map(sink, &p3, &us[0x90..0xb0], &MAP_U64_QWORD, allocations, |s, k, v| {
        s.put(&at(&p3, 0), k);
        s.unit(&at(&p3, 1), v, 0);
        Some(())
    })?;
    // [4] 0x43d9e00 one-child wrapper around Table 0x46a43e0.
    let p4 = at(&at(path, 4), 0);
    table(sink, &p4, &us[0x48..0x90], &TBL_US_META, allocations, |s, vp, v| {
        s.unit(&at(vp, 0), v, 0x48);
        table(s, &at(vp, 1), &v[0x0..0x48], &TBL_US_INNER, allocations, |s2, ivp, iv| {
            user_meta_inner(s2, ivp, iv)
        })
    })?;
    sink.address_set(&at(path, 5), &us[0xc8..0xe0], nodes)?;
    Some(())
}

/// `0x364ca70`: 16-byte two-arm enum key used by oracle maps `0x3c54640`,
/// `0x3c65bf0`, and `0x3c66af0`. Returns normalized logical key `(arm, sub, qword)`
/// so maps also reject semantic duplicates that differ only in unread padding.
fn oracle_key16(sink: &mut Sink, path: &[u64], k: &[u8]) -> Option<(u8, u8, u64)> {
    match k[0] {
        0 => {
            byte_enum(sink, &at(path, 0), k[1], 1)?; // 0x41f9590
            sink.put(&at(path, 3), &0u64.to_le_bytes());
            Some((0, k[1], 0))
        }
        1 => {
            let q = word(k, 8);
            sink.qword(&at(path, 1), k, 8);
            byte_enum(sink, &at(path, 2), k[1], 2)?; // 0x3d3a040
            sink.put(&at(path, 3), &1u64.to_le_bytes());
            Some((1, k[1], q))
        }
        _ => None,
    }
}

/// Map keyed by 16-byte enum `0x364ca70`, enforcing semantic key uniqueness
/// across unread padding bytes in addition to `locus_ftr::map` checks.
fn oracle_key16_map<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    layout: &Map,
    allocations: Allocs<'a>,
    mut visit_val: impl FnMut(&mut Sink, &[u64], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let mut seen = BTreeSet::new();
    let kp = at(path, 0);
    let vp = at(path, 1);
    map(sink, path, field, layout, allocations, |s, k, v| {
        let logical = oracle_key16(s, &kp, k)?;
        if !seen.insert(logical) {
            return None;
        }
        visit_val(s, &vp, v)
    })
}

/// `0x15b4950`: 32-byte `(f64, Option<Time>, Option<Time>)`, three lanes (`0x14bbf10`).
fn oracle_px_window(sink: &mut Sink, path: &[u64], b: &[u8]) {
    sink.qword(&at(path, 0), b, 0x0); // 0x1603ec0 -> 0x1419900
    opt_time(sink, &at(path, 1), b, 0x8); // 0x15d1540
    opt_time(sink, &at(path, 2), b, 0x14);
}

/// `0x3d2afa0` / `0x4506f60`: 48-byte five-lane oracle price entry.
fn oracle_px_entry(sink: &mut Sink, path: &[u64], b: &[u8]) {
    sink.qword(&at(path, 0), b, 0x0);
    sink.qword(&at(path, 1), b, 0x8);
    sink.qword(&at(path, 2), b, 0x10);
    opt_time(sink, &at(path, 3), b, 0x20); // 0x4513370
    sink.qword(&at(path, 4), b, 0x18);
}

/// `0x364cfb0`: 56-byte map value inside `oracle[2.0]`, three lanes.
fn oracle_val38<'a>(sink: &mut Sink, path: &[u64], v: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let p0 = at(path, 0);
    map(sink, &p0, &v[0x0..0x20], &MAP_ADDR_VAL18, allocations, |s, ak, av| {
        s.put(&at(&p0, 0), ak);
        let vp = at(&p0, 1);
        s.clock(&at(&vp, 0), av, 0x8); // 0x364cc10
        s.unit(&at(&vp, 1), av, 0x0);
        Some(())
    })?;
    // [1] 0x4513270: niche Option<NonZeroU64> (`word(+0x30) == 0` is None).
    sink.tagged(&at(path, 1), word(v, 0x30) != 0, |s, q| s.unit(q, v, 0x30));
    rev_pair(sink, &at(path, 2), v, 0x20); // 0x46f4560
    Some(())
}

/// `0x41f9b80`: 40-byte five-option map value inside `oracle[2.2.1]`.
fn oracle_val28(sink: &mut Sink, path: &[u64], v: &[u8]) -> Option<()> {
    // [0] 0x45143f0: niche Option<3-arm enum 0x41f92f0> (`3` is None).
    let p0 = at(path, 0);
    match v[0x22] {
        0..=2 => {
            byte_enum(sink, &at(&p0, 0), v[0x22], 2)?;
            sink.put(&at(&p0, 1), &1u64.to_le_bytes());
        }
        3 => sink.put(&at(&p0, 1), &0u64.to_le_bytes()),
        _ => return None,
    }
    // [1] 0x45146f0: dword-tagged Option<u64>.
    tagged_opt(sink, &at(path, 1), dword(v, 0x0), |s, q| {
        s.qword(q, v, 0x8);
        Some(())
    })?;
    // [2] 0x4514cf0: dword-tagged Option<f64>.
    tagged_opt(sink, &at(path, 2), dword(v, 0x10), |s, q| {
        s.qword(q, v, 0x18);
        Some(())
    })?;
    // [3], [4] 0x45142f0: niche Option<bool> (`2` is None).
    for (ci, off) in [(3u64, 0x20usize), (4, 0x21)] {
        let pb = at(path, ci);
        match v[off] {
            0 | 1 => {
                sink.put(&at(&pb, 0), &v[off..off + 1]);
                sink.put(&at(&pb, 1), &1u64.to_le_bytes());
            }
            2 => sink.put(&at(&pb, 1), &0u64.to_le_bytes()),
            _ => return None,
        }
    }
    Some(())
}

/// `[2]` `oracle` (`+0x148`, `0x1b0` B, `0x3918770`), nine lanes.
pub(super) fn oracle<'a>(
    sink: &mut Sink,
    path: &[u64],
    orc: &[u8],
    allocations: Allocs<'a>,
) -> Option<()> {
    // [0] +0x000: Vec<[0x20B; 3]> (`0x3d6b420` -> `0x3d3eaf0` -> `0x391baa0`).
    vec_visit(sink, &at(path, 0), &orc[0x0..0x18], ORACLE_TRI_STRIDE, allocations, |s, ep, elem| {
        let ip = at(ep, 0);
        for chunk in elem.chunks_exact(0x20) {
            s.clock(&at(&ip, 0), chunk, 0x10);
            s.unit(&at(&ip, 1), chunk, 0x0);
            s.unit(&at(&ip, 2), chunk, 0x8);
        }
        s.put(&at(ep, 1), &3u64.to_le_bytes());
        Some(())
    })?;
    // [1] +0x190: 0x15b4950.
    oracle_px_window(sink, &at(path, 1), &orc[0x190..0x1b0]);
    // [2] +0x018: 0x364c610 (0x98 B, four lanes).
    let o2 = &orc[0x18..0xb0];
    let p2 = at(path, 2);
    oracle_key16_map(sink, &at(&p2, 0), &o2[0x0..0x20], &MAP_KEY16_VAL38, allocations, |s, vp, v| {
        oracle_val38(s, vp, v, allocations)
    })?;
    let p21 = at(&p2, 1);
    map(sink, &p21, &o2[0x20..0x40], &MAP_ADDR_CLOCK, allocations, |s, ak, av| {
        s.put(&at(&p21, 0), ak);
        s.clock(&at(&p21, 1), av, 0);
        Some(())
    })?;
    // [2.2] +0x40: 0x41f96b0 (`0x38` B, two lanes: [0] 0x41f94a0 at +0x20, [1] Map 0x3c65bf0 at +0x00).
    let o22 = &o2[0x40..0x78];
    let p22 = at(&p2, 2);
    let p220 = at(&p22, 0);
    byte_enum(sink, &at(&p220, 0), o22[0x30], 2)?; // 0x41f92f0
    sink.qword(&at(&p220, 1), o22, 0x20);
    sink.qword(&at(&p220, 2), o22, 0x28);
    flag(sink, &at(&p220, 3), o22[0x31])?;
    flag(sink, &at(&p220, 4), o22[0x32])?;
    oracle_key16_map(sink, &at(&p22, 1), &o22[0x0..0x20], &MAP_KEY16_VAL28, allocations, |s, vp, v| {
        oracle_val28(s, vp, v)
    })?;
    oracle_key16_map(sink, &at(&p2, 3), &o2[0x78..0x98], &MAP_KEY16_VAL20, allocations, |s, vp, v| {
        oracle_px_window(s, vp, v);
        Some(())
    })?;
    // [3] +0x0b0: 0x3896d10 (`0x40` B, two lanes).
    let p3 = at(path, 3);
    let p30 = at(&p3, 0);
    map(sink, &p30, &orc[0xb0..0xd0], &MAP_U64_PX, allocations, |s, k, v| {
        s.put(&at(&p30, 0), k);
        oracle_px_entry(s, &at(&p30, 1), v);
        Some(())
    })?;
    oracle_px_window(sink, &at(&p3, 1), &orc[0xd0..0xf0]);
    // [4] +0x0f0: Map 0x3c50e00 (`u64 -> 0x4506f60`).
    let p4 = at(path, 4);
    map(sink, &p4, &orc[0xf0..0x110], &MAP_U64_PX, allocations, |s, k, v| {
        s.put(&at(&p4, 0), k);
        oracle_px_entry(s, &at(&p4, 1), v);
        Some(())
    })?;
    // [5] +0x110: Map 0x3c623b0 (`u64 -> qword`).
    let p5 = at(path, 5);
    map(sink, &p5, &orc[0x110..0x130], &MAP_U64_QWORD, allocations, |s, k, v| {
        s.put(&at(&p5, 0), k);
        s.put(&at(&p5, 1), v);
        Some(())
    })?;
    // [6], [7] +0x130, +0x150: Map 0x3c69800 (`u64 -> unit`).
    for (ci, off) in [(6u64, 0x130usize), (7, 0x150)] {
        let pi = at(path, ci);
        map(sink, &pi, &orc[off..off + 0x20], &MAP_U64_QWORD, allocations, |s, k, v| {
            s.put(&at(&pi, 0), k);
            s.unit(&at(&pi, 1), v, 0);
            Some(())
        })?;
    }
    // [8] +0x170: Map 0x4320520 -> 0x3c66af0 (`0x364ca70 -> 0x15b4950`).
    oracle_key16_map(sink, &at(path, 8), &orc[0x170..0x190], &MAP_KEY16_VAL20, allocations, |s, vp, v| {
        oracle_px_window(s, vp, v);
        Some(())
    })?;
    Some(())
}

/// `[9]` `halted_assets` (`+0x4c8`, `0x18` B, `0x450f8a0`): `BTreeSet<u64>`.
pub(super) fn halted_assets(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    u64_set(sink, path, field, allocations)
}

/// `0x44f3140` + `0x44ec010`: 1-byte two-level flattened enum key (`0..=22`).
/// Bytes `0..=7` select Arm 15 wrapping 8-arm enum `0x44ec010` (`[0, 0] = byte`,
/// `[1] = 15`); bytes `8..=22` select Arms `0..=14` (`[1] = byte - 8`).
fn moh_action_enum(sink: &mut Sink, path: &[u64], byte: u8) -> Option<()> {
    match byte {
        0..=7 => {
            byte_enum(sink, &at(path, 0), byte, 7)?;
            sink.put(&at(path, 1), &15u64.to_le_bytes());
            Some(())
        }
        8..=22 => {
            sink.put(&at(path, 1), &u64::from(byte - 8).to_le_bytes());
            Some(())
        }
        _ => None,
    }
}

/// `0x3b84b90`: `Box<0xb0 B>` (`moh` Arm 1 `[5]`), seven lanes.
fn moh_box<'a>(
    sink: &mut Sink,
    path: &[u64],
    ptr_word: u64,
    nodes: Allocs<'a>,
    allocations: Allocs<'a>,
) -> Option<()> {
    if ptr_word == 0 {
        return None;
    }
    let bx = allocations.get(&ptr_word)?.get(..MOH_BOX_LEN)?;
    sink.string(&at(path, 0), &bx[0x0..0x18], allocations)?;
    sink.string(&at(path, 1), &bx[0x18..0x30], allocations)?;
    sink.put(&at(path, 2), &bx[0x70..0x84]); // 0x44e7ed0 -> 0x141b9b0
    for (ci, off) in [(3u64, 0x84usize), (4, 0x99)] {
        tagged_opt(sink, &at(path, ci), u32::from(bx[off]), |s, q| {
            s.put(q, &bx[off + 1..off + 21]);
            Some(())
        })?;
    }
    let p5 = at(path, 5);
    map(sink, &p5, &bx[0x30..0x50], &MAP_U64_QWORD, allocations, |s, k, v| {
        s.put(&at(&p5, 0), k);
        s.unit(&at(&p5, 1), v, 0);
        Some(())
    })?;
    let p6 = at(path, 6);
    map(sink, &p6, &bx[0x50..0x70], &MAP_ENUM16_SET, allocations, |s, k, v| {
        moh_action_enum(s, &at(&p6, 0), k[0])?;
        s.address_set(&at(&p6, 1), v, nodes)
    })?;
    Some(())
}

/// `0x4512df0` -> `0x44e80d0`: niche `Option<0x40 B>` (`moh` Arm 1 `[8]`).
/// `word(+0) == (1 << 63) + 1` is `None`; `<= 1 << 63` is `Some`.
fn moh_opt_maps<'a>(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let tag = word(field, 0);
    if tag > MOH_OPT_NONE {
        return None;
    }
    if tag == MOH_OPT_NONE {
        sink.put(&at(path, 1), &0u64.to_le_bytes());
        return Some(());
    }
    let p0 = at(path, 0);
    let m0 = at(&p0, 0);
    map(sink, &m0, &field[0x0..0x20], &MAP_ADDR_OPT_BOOLS, allocations, |s, ak, av| {
        s.put(&at(&m0, 0), ak);
        // 0x4513af0: niche Option<(bool, bool)> (`2` is None; `Some` -> 0x44e9fe0).
        let vp = at(&m0, 1);
        match av[0] {
            0 | 1 => {
                let sp = at(&vp, 0);
                flag(s, &at(&sp, 0), av[0])?;
                flag(s, &at(&sp, 1), av[1])?;
                s.put(&at(&vp, 1), &1u64.to_le_bytes());
                Some(())
            }
            2 => {
                s.put(&at(&vp, 1), &0u64.to_le_bytes());
                Some(())
            }
            _ => None,
        }
    })?;
    let m1 = at(&p0, 1);
    map(sink, &m1, &field[0x20..0x40], &MAP_U64_QWORD, allocations, |s, k, v| {
        s.put(&at(&m1, 0), k);
        s.put(&at(&m1, 1), v);
        Some(())
    })?;
    sink.put(&at(path, 1), &1u64.to_le_bytes());
    Some(())
}

/// `[17]` `moh` (`+0x378`, `0x130` B, `0x44e7700`): 11-child two-arm niche enum.
/// `word(+0) == 1 << 63` selects Arm 0 (`[0..=3, 10]`); `< 1 << 63` selects Arm 1 (`[4..=10]`).
pub(super) fn moh<'a>(
    sink: &mut Sink,
    path: &[u64],
    m: &[u8],
    nodes: Allocs<'a>,
    allocations: Allocs<'a>,
) -> Option<()> {
    let disc = word(m, 0);
    if disc > NICHE_NONE {
        return None;
    }
    if disc == NICHE_NONE {
        // Arm 0 (sparse runner 0x41b0670: [0, 1, 2, 3, 10]).
        for (ci, off) in [(0u64, 0x8usize), (1, 0x28)] {
            let pi = at(path, ci);
            map(sink, &pi, &m[off..off + 0x20], &MAP_U64_QWORD, allocations, |s, k, v| {
                s.put(&at(&pi, 0), k);
                s.unit(&at(&pi, 1), v, 0);
                Some(())
            })?;
        }
        rev_pair(sink, &at(path, 2), m, 0x48);
        u64_set(sink, &at(path, 3), &m[0x58..0x70], allocations)?;
        sink.put(&at(path, 10), &0u64.to_le_bytes());
        return Some(());
    }
    // Arm 1 (sparse runner 0x41b0210: [4, 5, 6, 7, 8, 9, 10]).
    // [4] +0xf8: 0x44e7560 (6 qwords in order +8, +0x10, +0x18, +0x20, +0, +0x28).
    let p4 = at(path, 4);
    for (ci, off) in [
        (0u64, 0x100usize),
        (1, 0x108),
        (2, 0x110),
        (3, 0x118),
        (4, 0xf8),
        (5, 0x120),
    ] {
        sink.qword(&at(&p4, ci), m, off);
    }
    // [5] +0x128: Box<0xb0 B> (0x3b84b90).
    moh_box(sink, &at(path, 5), word(m, 0x128), nodes, allocations)?;
    // [6] +0xd0: 0x44e66c0 (five lanes).
    let p6 = at(path, 6);
    sink.clock(&at(&p6, 0), m, 0xd8);
    sink.clock(&at(&p6, 1), m, 0xe4);
    sink.qword(&at(&p6, 2), m, 0xd0);
    byte_enum(sink, &at(&p6, 3), m[0xf0], 3)?; // 0x44e8940 (4-arm jt 0x7d01a4)
    flag(sink, &at(&p6, 4), m[0xf1])?;
    // [7] +0x00: 0x4325560 one-child wrapper around Table 0x46a50c0.
    let p7 = at(&at(path, 7), 0);
    table(sink, &p7, &m[0x0..0x48], &TBL_MOH_ADDR_UNIT, allocations, |s, vp, v| {
        s.unit(vp, v, 0);
        Some(())
    })?;
    // [8] +0x90: niche Option<0x40 B> (0x4512df0).
    moh_opt_maps(sink, &at(path, 8), &m[0x90..0xd0], allocations)?;
    // [9] +0x48: Table 0x46a2f50 (`u64 -> 0x44e9dc0`).
    table(sink, &at(path, 9), &m[0x48..0x90], &TBL_MOH_U64_ENTRY, allocations, |s, vp, v| {
        // [0] 0x44e88d0: f64 (+0), 3-arm enum 0x3d1dc20 (+8).
        let e0 = at(vp, 0);
        s.qword(&at(&e0, 0), v, 0x0);
        byte_enum(s, &at(&e0, 1), v[0x8], 2)?;
        // [1] 0x4513370: niche Option<Time> (+0x10).
        opt_time(s, &at(vp, 1), v, 0x10);
        Some(())
    })?;
    sink.put(&at(path, 10), &1u64.to_le_bytes());
    Some(())
}
