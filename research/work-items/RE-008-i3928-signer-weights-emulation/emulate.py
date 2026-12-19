#!/usr/bin/env python3
"""Run the node #115 signer weight builder 0x4224b30 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets
0x4224b30..0x42258c8 with tools/x86_115.py. The binary is never executed. The
builder turns one resolved stake-history value (row cap and owner -> stake map)
plus the staking state into the signer -> weight map that the jailing body
passes to the vote tracker (call through slot 0x64e8d08 at 0x3c3c585). Every
callee runs on target bytes except the allocator, memcmp/memmove and the chain's
protected-key lookup 0x46f3fc0, which returns the fixture's key set.

    python3 emulate.py            # re-derive vectors.tsv and compare it
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402
from x86_115 import RAX, RCX, RDI, RDX, RSI, SHA256, load_image  # noqa: E402

# RE-008-i3928-vote-tracker-emulation (pinned by its MANIFEST): Harness (machine, allocator,
# ring fixtures), which itself loads the time codec from RE-008-i3928-jailing-body-emulation.
_spec = importlib.util.spec_from_file_location(
    "vote_tracker_emulation", HERE.parent / "RE-008-i3928-vote-tracker-emulation" / "emulate.py")
vt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vt)

BUILDER = (0x4224B30, 0x42258C8)
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tinputs\tweights"
MIN = 1 << 63
U64 = (1 << 64) - 1
CHAIN = 4

REAL = {
    0x4224B30: "signer weight builder",
    0x3D70A50: "collect (owner, epoch minimum) from the stake map (40-B rows, word at +24)",
    0x4362D10: "insertion sort of ranked owners (2..=20 rows)",
    0x436CA80: "insert_tail of that sort",
    0x3BCC5B0: "eligibility filter and row cap driver",
    0x3D5D540: "eligibility predicate: record, protected, self-delegation minimum (+0x308)",
    0x4554CB0: "ring search of the validator records (+0xd0, 0x70-B rows)",
    0x4551930: "ring search of the delegations (+0xf0, 0x38-B rows)",
    0x45523A0: "ring search of one user's delegations (0x30-B rows)",
    0x3D99000: "dedup of equal adjacent rows (keep last)",
    0x4563680: "sorted owner map construction",
    0x4505590: "owner map entry / insert",
    0x3BCB9A0: "signer projection driver",
    0x3DBFFF0: "map owners to profile signers (+0xd0, signer at row+0x54)",
    0x3CCD670: "L1Map::entry on the owner weight map (protected top-up)",
    0x4553FD0: "ring search of that map",
    0x3F18BA0: "entry or_insert(0)",
    0x4549260: "VecDeque insert at index, 32-B rows",
    0x455E4C0: "RawVec grow_one (slot 0x64eacd8)",
    0x43BBE20: "RawVec grow_amortized (slot 0x64ea750)",
    0x43BD550: "RawVec finish_grow",
    0x456FB70: "VecDeque wrap_copy, 32-B rows",
    0x36EA3E0: "driftsort entry for ranked owners, 21+ rows (slot 0x64e9100)",
    0x3E1CC70: "driftsort_main of ranked owners",
    0x42FEDF0: "stable sort body of ranked owners (slot 0x64e9b30)",
    0x43B9380: "small-sort / merge helper",
    0x43679D0: "insertion sort helper",
    0x36E8590: "driftsort entry for eligible owners (slot 0x64e90c8)",
    0x3E1ACD0: "driftsort_main of eligible owners",
    0x42C81D0: "stable sort body of eligible owners (slot 0x64e9b08)",
    0x4381C00: "small-sort helper of eligible owners",
    0x36F4E20: "driftsort entry for signer rows (slot 0x64e92c8)",
    0x3E8E7A0: "driftsort_main of signer rows",
}
STUBS = {
    0x46F3FC0: "protected keys for the chain (slot 0x64e5be8): returns the fixture's BTreeSet",
}

addr = vt.addr


def prof(owner):
    """Default signer of an owner in these fixtures: high nibble set."""
    return bytes([owner[0] | 0x80]) * 20


# ---------------------------------------------------------------- Python mirror of the Rust model

def model(c):
    """snapshot.rs select_epoch_owners + voting_weights, validator_lifecycle.rs signer_weights."""
    protected = set(c["protected"])
    ranked = sorted(((o, mn) for o, (mn, _) in c["active"].items()),
                    key=lambda r: (r[0] not in protected, -r[1], r[0]))
    minimum = c["min"]
    selected = {}
    for owner, mn in ranked:
        if c["limit"] is not None and len(selected) >= c["limit"]:
            break
        ok = owner in c["records"] and (owner in protected or minimum == 0
                                        or c["self"].get(owner, -1) >= minimum)
        if ok:
            selected[owner] = mn
    w = dict(selected)
    if all(v == 0 for v in w.values()):
        for o in w:
            if not protected or o in protected:
                w[o] = 1
    total = sum(w.values())
    if total <= U64 and not (total == 0 and w):
        scaled = sub = largest = 0
        overflow = False
        for o in sorted(w):
            if w[o] * 1000 > U64:
                overflow = True
                break
            w[o] = w[o] * 1000 // total
            scaled += w[o]
            if o in protected:
                sub += w[o]
                largest = max(largest, w[o])
        if not overflow:
            gap = 2 * scaled + 3 * largest - 3 * sub
            if gap >= 0 and len(protected) >= 4:
                extra = -(-(gap + 1) // (len(protected) - 3))
                for o in protected:
                    w[o] = w.get(o, 0) + extra
    rows = sorted(((c["records"].get(o, o), v) for o, v in sorted(w.items())), key=lambda r: r[0])
    out = {}
    for s, v in rows:
        out[s] = v          # keep last of equal signers
    return out


# ---------------------------------------------------------------- cases

def owners(*bs):
    return [addr(b) for b in bs]


def case_list():
    out = []

    def case(name, active, records=None, protected=(), limit=None, minimum=0, self_=None):
        if records is None:
            records = {o: prof(o) for o in active}
        out.append((name, dict(active=active, records=records, protected=list(protected), limit=limit,
                               min=minimum, self=self_ or {})))

    a2 = {addr(0x11): (10, 99), addr(0x22): (30, 1)}
    case("two_owners", a2)
    case("empty_active", {})
    case("single_owner", {addr(0x11): (7, 7)})
    case("limit_one_takes_largest", a2, limit=1)
    case("limit_zero", a2, limit=0)
    case("limit_above_len", a2, limit=5)
    a4 = {addr(0x11): (5, 0), addr(0x22): (5, 0), addr(0x33): (9, 0), addr(0x44): (1, 0)}
    case("tie_breaks_by_owner_limit_two", a4, limit=2)
    case("tie_breaks_by_owner_limit_three", a4, limit=3)
    case("protected_ranks_first", a4, protected=owners(0x44), limit=1)
    case("protected_ranks_first_limit_two", a4, protected=owners(0x44, 0x11), limit=2)
    case("missing_record_skipped", a4, records={o: prof(o) for o in owners(0x11, 0x22, 0x44)}, limit=2)
    case("missing_record_not_counted", a4, records={o: prof(o) for o in owners(0x22, 0x44)})
    m = {addr(0x11): 4, addr(0x22): 5, addr(0x33): 6}
    case("min_self_delegation", a4, minimum=5, self_=m)
    case("min_self_delegation_protected_bypass", a4, minimum=5, self_=m, protected=owners(0x44))
    case("min_self_delegation_limit", a4, minimum=5, self_=m, limit=1)
    case("min_large", a4, minimum=U64, self_={addr(0x33): U64})
    case("all_zero_no_protected", {addr(0x11): (0, 1), addr(0x22): (0, 2)})
    case("all_zero_protected_only", {addr(0x11): (0, 1), addr(0x22): (0, 2)}, protected=owners(0x22))
    case("all_zero_protected_absent", {addr(0x11): (0, 1), addr(0x22): (0, 2)}, protected=owners(0x55))
    case("zero_and_nonzero", {addr(0x11): (0, 1), addr(0x22): (3, 2)})
    case("total_overflow_unscaled", {addr(0x11): (U64, 0), addr(0x22): (1, 0)})
    case("product_overflow_partial", {addr(0x11): (1, 0), addr(0x22): (U64 // 999, 0)})
    case("floor_division", {addr(0x11): (1, 0), addr(0x22): (1, 0), addr(0x33): (1, 0)})
    p4 = owners(0x11, 0x22, 0x33, 0x44)
    a5 = {addr(0x11): (10, 0), addr(0x22): (10, 0), addr(0x33): (10, 0), addr(0x44): (10, 0), addr(0x55): (60, 0)}
    case("four_protected_redistribute", a5, protected=p4)
    case("three_protected_no_redistribute", a5, protected=p4[:3])
    case("five_protected_one_unregistered", a5, protected=p4 + owners(0x66))
    case("protected_majority_no_gap", {o: (100, 0) for o in p4} | {addr(0x55): (1, 0)}, protected=p4)
    case("signer_collides_with_protected_owner", a5,
         records={addr(0x11): prof(addr(0x11)), addr(0x22): addr(0x66), addr(0x33): prof(addr(0x33)),
                  addr(0x44): prof(addr(0x44)), addr(0x55): prof(addr(0x55))},
         protected=p4 + owners(0x66))
    case("signer_equals_other_owner", {addr(0x11): (10, 0), addr(0x22): (20, 0)},
         records={addr(0x11): addr(0x22), addr(0x22): addr(0x11)})
    case("twenty_rows", {addr(0x10 + i): (i * 7 % 11, 0) for i in range(20)}, limit=12)
    case("twenty_one_rows", {addr(0x10 + i): (i * 7 % 11, 0) for i in range(21)}, limit=12,
         protected=owners(0x13, 0x20))
    case("forty_rows_min", {addr(0x10 + i): (i % 5, 0) for i in range(40)}, minimum=3,
         self_={addr(0x10 + i): i % 7 for i in range(40)}, limit=25)
    return out


# ---------------------------------------------------------------- emulation

def set_leaf(h, keys):
    """BTreeSet<[u8; 20]> leaf: keys at +0x8, len u16 at +0xe6 (same layout as state+0x180)."""
    node = h.blob(bytes(0xE8))
    for i, k in enumerate(sorted(keys)):
        h.m.memory.put_bytes(node + 8 + 20 * i, k)
    h.m.memory.write(node + 0xE6, 2, len(keys))
    return node


def run_case(image, c, patches=None):
    h = vt.Harness(image, patches)
    m = h.m
    m.real = frozenset(REAL)
    if not patches:
        m.seen = SEEN
    prot = sorted(c["protected"])
    assert len(prot) <= 11
    desc = h.blob(struct.pack("<QQQ", set_leaf(h, prot) if prot else 0, 0, len(prot)) + bytes(8))
    m.slots[0x46F3FC0] = lambda mach: mach.regs.__setitem__(RAX, desc)
    st = h.blob(bytes(0x400))
    recs = []
    for owner, signer in sorted(c["records"].items()):
        r = bytearray(0x70)
        r[0:20] = owner
        r[0x54:0x68] = signer
        recs.append(bytes(r))
    m.memory.put_bytes(st + 0xD0, h.ring(recs, 0x70, max(len(recs), 4)))
    users = []
    for owner, amount in sorted(c["self"].items()):
        inner = h.ring([owner + bytes(4) + struct.pack("<Q", amount)], 0x30, 1)
        users.append(owner + bytes(4) + inner)
    m.memory.put_bytes(st + 0xF0, h.ring(users, 0x38, max(len(users), 4)))
    m.memory.write(st + 0x308, 8, c["min"])
    rows = [o + bytes(4) + struct.pack("<QQ", mn, cur) for o, (mn, cur) in sorted(c["active"].items())]
    limit = b"\x00" + bytes(15) if c["limit"] is None else b"\x01" + bytes(7) + struct.pack("<Q", c["limit"])
    row = h.blob(limit + h.ring(rows, 0x28, max(len(rows), 4)))
    out = h.blob(bytes(0x20))
    m.run(BUILDER[0], {RDI: out, RSI: row, RDX: CHAIN, RCX: st})
    cap, buf, head, n = struct.unpack("<QQQQ", m.memory.bytes_at(out, 32))
    assert cap != MIN, "output in B-tree form"
    got = {}
    for i in range(n):
        r = m.memory.bytes_at(buf + ((head + i) % cap) * 0x20, 0x20)
        got[r[:20]] = struct.unpack("<Q", r[0x18:0x20])[0]
    assert list(got) == sorted(got), "output unsorted"
    return got


SEEN = set()


def fmt_map(d, fmt=str):
    return "+".join(f"{k[0]:02x}:{fmt(v)}" for k, v in sorted(d.items())) or "-"


def fmt_inputs(c):
    return ";".join([
        f"limit={'-' if c['limit'] is None else c['limit']}", f"min={c['min']}",
        f"protected={'+'.join(f'{k[0]:02x}' for k in sorted(c['protected'])) or '-'}",
        f"active={fmt_map(c['active'], lambda v: f'{v[0]}/{v[1]}')}",
        f"records={fmt_map(c['records'], lambda s: f'{s[0]:02x}')}",
        f"self={fmt_map(c['self'])}",
    ])


def run_all(image, patches=None):
    rows = []
    for name, c in case_list():
        got = run_case(image, c, patches)
        want = model(c)
        assert got == want, f"{name}: target {fmt_map(got)} model {fmt_map(want)}"
        rows.append((name, fmt_inputs(c), fmt_map(got)))
    return rows


CONTROLS = [
    # (name, va, byte): each must make the emulation disagree with the model or halt
    ("scale_1000_to_999", 0x422529D, 0xE7),
    ("protected_min_4_to_5", 0x4225410, 0x05),
    ("gap_factor_3_to_2", 0x42253C7, 0x02),
    ("self_delegation_jb_to_jbe", 0x3D5D8C3, 0x86),
    ("rank_owner_tie_jns_to_js", 0x4362F75, 0x88),
    ("rank_protected_first_xor_1_to_0", 0x4362F44, 0x00),
]


def run_controls(image):
    caught = []
    for name, va, byte in CONTROLS:
        assert image.blob[image.offset(va)] != byte, name
        try:
            run_all(image, patches={va: byte})
        except (AssertionError, x86_115.Halt):
            caught.append(name)
            continue
        raise SystemExit(f"control {name} not detected")
    return caught


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA256)
    for va in REAL:
        assert image.exact_fde(va)[0] == va, f"{va:#x} is not an FDE start"
    assert image.exact_fde(BUILDER[0]) == BUILDER
    rows = run_all(image)
    text = "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("vectors.tsv differs from the #115 emulation")
    missing = sorted(hex(va) for va in REAL if va not in SEEN)
    assert not missing, f"listed as run on target bytes but never entered: {missing}"
    body = [row.va for row in x86_115.decode_range(image, *BUILDER)]
    hit = sum(1 for va in body if va in SEEN)
    caught = run_controls(image)
    print(f"OK: {len(rows)} #115 cases through 0x4224b30 match the model; {len(caught)}/{len(CONTROLS)} byte-patch "
          f"controls detected; {len(REAL)} functions entered on target bytes; builder instructions executed {hit}/{len(body)}")


if __name__ == "__main__":
    main()
