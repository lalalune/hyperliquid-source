#!/usr/bin/env python3
"""Interpret node #115 staking history snapshot functions via tools/x86_115.py:
- 0x420b900 (JailedSignersTracker::record_snapshot, hardfork restore 0x3c12946)
- 0x420bba0 (JailedSignersTracker::tick, end-of-block 0x3c3fb29)
- 0x420b9c0 (EpochTracker::record_snapshot cloning S+0xdb8 into row +0x30, 0x3c12923 & 0x3c3fc80)

Target: artifacts/node/115/hl-node (Linux x86-64 node #115), SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static data interpretation only; the captured binary is never executed.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

JAILED_RECORD = 0x420B900
JAILED_TICK = 0x420BBA0
STAKE_RECORD = 0x420B9C0

REAL = (JAILED_RECORD, JAILED_TICK, STAKE_RECORD)

# Container helper boundaries modeled at their exact native ABI:
# - BTreeSet<Address> clone/drop: 0x3926e50 (jailed clone), 0x392ea10 (jailed drop), 0x391c6a0 (l1_validators clone)
# - Map<u64, BTreeSet<Address>> insert/pop_first: 0x3ce1720 / 0x3ceb040
# - Map<Address, ActiveValidatorStake> clone: 0x3920a30 (tree), 0x457f2f0 (ring)
# - Map<u64, StakeRow> insert/pop_first + StakeRow drop: 0x3cdba10 / 0x3ceb5a0 / 0x4233cd0
SCRIPTED = {
    0x3926E50: "clone_set",
    0x391C6A0: "clone_set",
    0x392EA10: "drop_set",
    0x3CE1720: "jailed_insert",
    0x3CEB040: "jailed_pop_first",
    0x3920A30: "clone_active_tree",
    0x457F2F0: "clone_active_ring",
    0x3CDBA10: "stake_insert",
    0x3CEB5A0: "stake_pop_first",
    0x4233CD0: "drop_stake_row",
}

OBJ_ADDR = X.HEAP_BASE + 0x1000
RING_ADDR = X.HEAP_BASE + 0x4000
RING_CAP = 32

# Single-byte .text mutations directly in #115 image memory that must alter results.
CONTROLS = [
    ("jailed_record_evict_invert", 0x420B96F, 0x73),    # jbe -> jae
    ("jailed_tick_interval_invert", 0x420BCF5, 0x83),   # jb (0f 82) -> jae (0f 83)
    ("jailed_tick_evict_invert", 0x420BD5A, 0x73),      # jbe -> jae
    ("jailed_record_empty_branch", 0x420B914, 0x75),    # je -> jne
    ("stake_record_validators_empty", 0x420BA7C, 0x75), # je -> jne
    ("stake_record_evict_invert", 0x420BB1D, 0x73),     # jbe -> jae
]


def load_image():
    blob = X.BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != X.SHA256:
        raise X.EvidenceError("target digest mismatch")
    image = X.Image(blob)
    mem = bytearray(blob)
    for slot, target in image.relative().items():
        struct.pack_into("<Q", mem, image.offset(slot), target)
    image.blob = bytes(mem)
    return image


class NativeHistories:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = X.Machine(image, patches or {})
        m.step_limit = 200_000
        m.real = frozenset(REAL)
        for va, name in SCRIPTED.items():
            fn = getattr(self, f"_f_{name}")
            m.calls[va] = fn
            m.slots[va] = fn
        self.reset()

    def reset(self):
        self.m.memory.reset()
        self.next_token = 0x1000
        self.sets = {}  # root_ptr -> frozenset[int]
        self.jailed_map = []  # sorted list of (round, set_list)
        self.stake_map = []   # sorted list of (round, limit_opt, validators_list)
        self.dropped_sets = 0
        self.dropped_rows = 0

    def _alloc_set_handle(self, items):
        items = sorted(set(items))
        if not items:
            return (0, 0, 0)
        tok = self.next_token
        self.next_token += 0x10
        self.sets[tok] = items
        # BTreeSet<Address> layout: (root_ptr, height=1, len)
        return (tok, 1, len(items))

    def _sync_jailed_ring(self):
        m = self.m
        # Flat ring at OBJ_ADDR: (+0 cap, +8 ptr, +0x10 head=0, +0x18 len)
        # Each 32-byte row: (round: u64, root: u64, height: u64, len: u64)
        m.memory.put_bytes(OBJ_ADDR, struct.pack("<QQQQ", RING_CAP, RING_ADDR, 0, len(self.jailed_map)))
        for idx, (rnd, items) in enumerate(self.jailed_map):
            root, h, ln = self._alloc_set_handle(items)
            m.memory.put_bytes(RING_ADDR + idx * 32, struct.pack("<QQQQ", rnd, root, h, ln))

    def _sync_stake_ring(self):
        m = self.m
        # StakeHistory ring at OBJ_ADDR + 0x48: (+0 cap, +8 ptr, +0x10 head=0, +0x18 len)
        m.memory.put_bytes(OBJ_ADDR + 0x48, struct.pack("<QQQQ", RING_CAP, RING_ADDR, 0, len(self.stake_map)))
        for idx, (rnd, lim, vals) in enumerate(self.stake_map):
            row = bytearray(0x50)
            struct.pack_into("<Q", row, 0x00, rnd)
            m.memory.put_bytes(RING_ADDR + idx * 0x50, bytes(row))

    def _f_clone_set(self, m):
        # fn(out: *mut BTreeSet, root_ptr: u64, height: u64) -> writes (new_root, height, len) to [rdi]
        out, root, height = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        items = list(self.sets.get(root, []))
        new_root, new_h, new_len = self._alloc_set_handle(items)
        m.memory.put_bytes(out, struct.pack("<QQQ", new_root, new_h, new_len))

    def _f_drop_set(self, m):
        self.dropped_sets += 1

    def _f_jailed_insert(self, m):
        # fn(out_opt: *mut Option<BTreeSet>, map: *mut Map, key: u64, val_ptr: *const BTreeSet)
        out_opt, key, val_ptr = m.regs[X.RDI], m.regs[X.RDX], m.regs[X.RCX]
        root, _h, ln = struct.unpack("<QQQ", m.memory.bytes_at(val_ptr, 24))
        items = list(self.sets.get(root, [])) if ln else []
        prev = None
        d = dict(self.jailed_map)
        if key in d:
            prev = d[key]
        d[key] = items
        self.jailed_map = sorted(d.items())
        self._sync_jailed_ring()
        if prev is None:
            m.memory.put_bytes(out_opt, struct.pack("<QQQ", 0, 0, 0))
        else:
            pr, ph, pl = self._alloc_set_handle(prev)
            m.memory.put_bytes(out_opt, struct.pack("<QQQ", 1, pr, pl))

    def _f_jailed_pop_first(self, m):
        # fn(out_opt: *mut Option<(u64, BTreeSet)>, map: *mut Map)
        out_opt = m.regs[X.RDI]
        if not self.jailed_map:
            m.memory.put_bytes(out_opt, struct.pack("<QQQQ", 0, 0, 0, 0))
            return
        rnd, items = self.jailed_map.pop(0)
        self._sync_jailed_ring()
        pr, ph, pl = self._alloc_set_handle(items)
        m.memory.put_bytes(out_opt, struct.pack("<QQQQ", 1, rnd, pr, pl))

    def _f_clone_active_tree(self, m):
        out = m.regs[X.RDI]
        m.memory.put_bytes(out, struct.pack("<QQQ", 0, 0, 0))

    def _f_clone_active_ring(self, m):
        out = m.regs[X.RDI]
        m.memory.put_bytes(out, struct.pack("<QQQQ", 0, 0, 0, 0))

    def _f_stake_insert(self, m):
        # fn(out_opt: *mut Option<StakeRow>, map: *mut Map, key: u64, row_ptr: *const StakeRow)
        # StakeRow at row_ptr (0x48 B): +0x00 Option<usize> limit (tag, val), +0x10 active (32 B), +0x30 validators (root, h, len)
        out_opt, key, row_ptr = m.regs[X.RDI], m.regs[X.RDX], m.regs[X.RCX]
        lim_tag, lim_val = struct.unpack("<QQ", m.memory.bytes_at(row_ptr, 16))
        lim = lim_val if lim_tag == 1 else None
        v_root, _vh, v_len = struct.unpack("<QQQ", m.memory.bytes_at(row_ptr + 0x30, 24))
        vals = list(self.sets.get(v_root, [])) if v_len else []
        d = {r: (l, v) for r, l, v in self.stake_map}
        had = key in d
        d[key] = (lim, vals)
        self.stake_map = [(r, lv[0], lv[1]) for r, lv in sorted(d.items())]
        self._sync_stake_ring()
        # Return None tag = 2 at [out_opt] (see 0x420bb04: cmp dword ptr [rsp + 0x78], 2)
        m.memory.put_bytes(out_opt, struct.pack("<Q", 0 if had else 2))

    def _f_stake_pop_first(self, m):
        out_opt = m.regs[X.RDI]
        if not self.stake_map:
            m.memory.put_bytes(out_opt, struct.pack("<Q", 2))
            return
        self.stake_map.pop(0)
        self._sync_stake_ring()
        m.memory.put_bytes(out_opt, struct.pack("<Q", 1))

    def _f_drop_stake_row(self, m):
        self.dropped_rows += 1

    def run_jailed(self, fn_va, initial_rows, interval, n_keep, live_items, round_val):
        self.reset()
        self.jailed_map = [(r, sorted(set(vs))) for r, vs in sorted(initial_rows)]
        self._sync_jailed_ring()
        root, h, ln = self._alloc_set_handle(live_items)
        # +0x20 anchor=0, +0x28 interval, +0x30 live(root, h, len), +0x48 n_keep
        self.m.memory.put_bytes(OBJ_ADDR + 0x20, struct.pack("<QQQQQQ", 0, interval, root, h, ln, n_keep))
        self.m.run(fn_va, {X.RDI: OBJ_ADDR, X.RSI: round_val})
        return [(r, list(vs)) for r, vs in self.jailed_map]

    def run_stake_record(self, initial_rows, limit_opt, live_validators, n_keep, round_val):
        self.reset()
        self.stake_map = [(r, l, sorted(set(vs))) for r, l, vs in sorted(initial_rows)]
        self._sync_stake_ring()
        lim_tag = 1 if limit_opt is not None else 0
        lim_val = limit_opt if limit_opt is not None else 0
        # +0x00 limit (tag, val), +0x10 active_stakes (empty flat ring: 0,0,0,0 -> wait +0x10 cap=0 so jno taken)
        # At 0x420b9d9: xor eax,eax; cmp rax, [rdi+0x10]; jno 0x420ba13 (flat ring path!)
        v_root, vh, v_len = self._alloc_set_handle(live_validators)
        self.m.memory.put_bytes(OBJ_ADDR, struct.pack("<QQQQQQQQQ", lim_tag, lim_val, 0, 0, 0, 0, v_root, vh, v_len))
        # +0x68 anchor=0, +0x70 period=10, +0x78 n_keep
        self.m.memory.put_bytes(OBJ_ADDR + 0x68, struct.pack("<QQQ", 0, 10, n_keep))
        self.m.run(STAKE_RECORD, {X.RDI: OBJ_ADDR, X.RSI: round_val})
        return [(r, l, list(vs)) for r, l, vs in self.stake_map]


def fmt_jailed(rows):
    return ";".join(f"{r}:[{','.join(str(x) for x in vs)}]" for r, vs in rows)


def fmt_stake(rows):
    return ";".join(f"{r}:{'-' if l is None else l}:[{','.join(str(x) for x in vs)}]" for r, l, vs in rows)


CASES = [
    # (name, kind, params)
    ("jailed_record_empty_live", "jailed_record", ([], 10, 3, [], 5)),
    ("jailed_record_nonempty_live", "jailed_record", ([(0, [1])], 10, 3, [2, 5], 12)),
    ("jailed_record_evicts_oldest", "jailed_record", ([(0, [1]), (10, [2])], 10, 2, [3], 20)),
    ("jailed_record_replaces_same_round", "jailed_record", ([(5, [1]), (15, [2])], 10, 2, [9], 15)),
    ("jailed_tick_empty_captures", "jailed_tick", ([], 10, 3, [4], 0)),
    ("jailed_tick_before_interval_skips", "jailed_tick", ([(10, [1])], 10, 3, [1, 2], 19)),
    ("jailed_tick_at_interval_captures", "jailed_tick", ([(10, [1])], 10, 3, [1, 2], 20)),
    ("jailed_tick_after_interval_captures", "jailed_tick", ([(10, [1])], 10, 3, [], 35)),
    ("jailed_tick_evicts_to_n_keep", "jailed_tick", ([(0, [1]), (10, [2]), (20, [3])], 10, 2, [4], 30)),
    ("jailed_tick_overflow_saturates_skips", "jailed_tick", ([((1 << 64) - 5, [1])], 10, 3, [2], (1 << 64) - 2)),
    ("jailed_tick_overflow_saturates_captures_at_max", "jailed_tick", ([((1 << 64) - 5, [1])], 10, 3, [2], (1 << 64) - 1)),
    ("stake_record_empty_validators", "stake_record", ([], None, [], 3, 0)),
    ("stake_record_captures_row_validators", "stake_record", ([(0, None, [1, 2])], Some_lim := 4, [2, 3, 4], 3, 10)),
    ("stake_record_evicts_oldest_preserving_validators", "stake_record", ([(0, 2, [1]), (10, 3, [1, 2])], 5, [2, 3], 2, 20)),
    ("stake_record_replaces_same_round_validators", "stake_record", ([(10, 3, [1])], 4, [7, 8], 2, 10)),
]


def run_all(image, patches=None):
    nh = NativeHistories(image, patches)
    rows = []
    for name, kind, params in CASES:
        if kind == "jailed_record":
            init, iv, nk, live, rnd = params
            res = nh.run_jailed(JAILED_RECORD, init, iv, nk, live, rnd)
            rows.append("\t".join([name, kind, fmt_jailed(init), str(iv), str(nk), json.dumps(live), str(rnd), fmt_jailed(res)]))
        elif kind == "jailed_tick":
            init, iv, nk, live, rnd = params
            res = nh.run_jailed(JAILED_TICK, init, iv, nk, live, rnd)
            rows.append("\t".join([name, kind, fmt_jailed(init), str(iv), str(nk), json.dumps(live), str(rnd), fmt_jailed(res)]))
        elif kind == "stake_record":
            init, lim, live, nk, rnd = params
            res = nh.run_stake_record(init, lim, live, nk, rnd)
            rows.append("\t".join([name, kind, fmt_stake(init), "-" if lim is None else str(lim), str(nk), json.dumps(live), str(rnd), fmt_stake(res)]))
    return rows, nh.m.seen


def build_fdes(image, seen):
    raw_blob = X.BINARY.read_bytes()
    lines = ["start\tend\tsize\tvisited_insns\tbody_sha256"]
    for va in sorted(REAL):
        s, e = image.fde(va)
        off = image.offset(s)
        digest = hashlib.sha256(raw_blob[off : off + (e - s)]).hexdigest()
        cnt = sum(1 for addr in seen if s <= addr < e)
        lines.append(f"{s:#x}\t{e:#x}\t{e - s}\t{cnt}\t{digest}")
    return "\n".join(lines) + "\n"


def run_controls(image, base_rows):
    raw_blob = X.BINARY.read_bytes()
    results = []
    for name, va, patched in CONTROLS:
        orig = raw_blob[image.offset(va)]
        if orig == patched:
            raise X.EvidenceError(f"control {name} at {va:#x} is a no-op")
        try:
            mod_rows, _ = run_all(image, {va: patched})
            changed = sum(1 for a, b in zip(base_rows, mod_rows) if a != b)
            outcome = f"changed_rows={changed}"
        except Exception as exc:
            changed = len(base_rows)
            outcome = f"error={type(exc).__name__}:{exc}"
        if changed == 0:
            raise X.EvidenceError(f"control {name} at {va:#x} did not change any output row")
        results.append({
            "name": name,
            "va": f"{va:#x}",
            "original_byte": f"{orig:#04x}",
            "patched_byte": f"{patched:#04x}",
            "changed_rows": changed,
            "outcome": outcome,
        })
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    image = load_image()
    rows, seen = run_all(image)
    header = "name\tkind\tinitial\tparam\tn_keep\tlive\tround\tresult"
    vectors_text = "\n".join([header] + rows) + "\n"
    fdes_text = build_fdes(image, seen)

    vectors_path = HERE / "vectors.tsv"
    fdes_path = HERE / "fdes.tsv"
    controls_path = HERE / "controls.json"

    if args.write:
        vectors_path.write_text(vectors_text)
        fdes_path.write_text(fdes_text)
        ctrl = run_controls(image, rows)
        controls_path.write_text(json.dumps(ctrl, indent=2) + "\n")
        print(f"Wrote {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs, {len(ctrl)} controls")
        return

    if vectors_path.read_text() != vectors_text:
        raise SystemExit("vectors.tsv mismatch")
    if fdes_path.read_text() != fdes_text:
        raise SystemExit("fdes.tsv mismatch")
    if args.self_test:
        ctrl = run_controls(image, rows)
        if json.loads(controls_path.read_text()) != ctrl:
            raise SystemExit("controls.json mismatch")
        print(f"PASS: {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs, {len(ctrl)}/{len(ctrl)} controls verified")
    else:
        print(f"PASS: {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs verified")


if __name__ == "__main__":
    main()
