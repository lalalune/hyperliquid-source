#!/usr/bin/env python3
"""Run node #115 delegate_or_undelegate 0x3c34fd0 in its undelegate modes on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, 0x3c34fd0 (slot 0x64e7e70) entered directly with an argument block in mode 0
(checked undelegate), mode 1 and other non-2 values (unchecked), and mode 2 with the lockup byte
clear (the TokenDelegate delegate path). The undelegate body 0x4221510, the active-stake sub
0x42258d0, the self-undelegation disable tail 0x3c35377..0x3c35875 and every callee they reach
(entries, or_insert defaults, ring removes, B-tree searches and removals) run on target bytes.
State builder, container forms, stubs and post-state reader are those of
RE-008-i3928-reward-delegation-btree-emulation (imported, pinned by its MANIFEST). The binary is
never executed.

    python3 emulate.py            # re-derive vectors.tsv, compare it, run the byte controls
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

from x86_115 import RDI, RDX, RSI, SHA256, Halt, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# RE-008-i3928-reward-delegation-btree-emulation: state builder with ring or B-tree maps, post-state
# reader, harness (it imports the ring delegation, distribution and jailing-body packets).
bd = _load("reward_delegation_btree_emulation", "RE-008-i3928-reward-delegation-btree-emulation/emulate.py")
dl, rd, jb = bd.dl, bd.rd, bd.jb

DELEGATE = (0x3C34FD0, 0x3C35A0E)
UNDELEGATE = (0x4221510, 0x4221A8E)
SUB_ACTIVE = (0x42258D0, 0x4225A2C)
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tinputs\tstatus\tpost\tshapes"
U64 = (1 << 64) - 1
NOW = dl.NOW
MIN_SELF_308 = 0x308                 # cmpq 0x308(%r13),%rax at 0x3c35862

# Callees this packet adds to the delegation packets' REAL sets; each start is checked against its
# exact FDE. Filled in from the halts of the first runs (unmodelled call -> listed here).
REAL = {
    0x4221510: "undelegate body (0x3c35330)",
    0x42258D0: "active-stake sub (0x3c35372)",
    0x3F18E50: "inner record entry or_insert_with (user, now, epoch) (0x422196e)",
    0x3CE5A20: "L1Map::remove, inner delegation map (0x422182c)",
    0x3CE53D0: "L1Map::remove, +0xf0 user row (0x422184c)",
    0x42318D0: "drop of the removed +0xf0 value (0x4221854)",
    0x3CE4C60: "L1Map::remove, inner record map (0x42219e9)",
    0x3CE8A30: "L1Map::remove, +0x110 validator row (0x4221a0b)",
    0x42341E0: "drop of the removed +0x110 value (0x4221a13)",
    0x3CC6990: "L1Map::get, +0xf0 (0x3c35845)",
    0x3CC6020: "L1Map::get, inner delegation map (0x3c35855)",
    # B-tree forms
    0x3903D90: "+0x288 B-tree search (0x3c353ce)",
    0x3712370: "+0xf0 B-tree entry remove (0x3ce5514 in 0x3ce53d0)",
    0x35BCE90: "+0xf0 B-tree remove_kv_tracking (0x371238f)",
    0x359EB10: "+0xf0 B-tree leaf remove (0x35bd0fd)",
    0x39019F0: "inner delegation B-tree search (0x3ce5a57 in 0x3ce5a20)",
    0x35B7980: "inner B-tree remove_kv_tracking (0x3901af8)",
    0x359E040: "inner B-tree leaf remove (0x35b7bdd)",
    0x39017D0: "inner record B-tree search (0x3ce4c99 in 0x3ce4c60)",
    0x3530560: "inner B-tree underflow rebalance (0x359e241)",
    0x3712480: "+0x110 B-tree entry remove (0x3ce8b74 in 0x3ce8a30)",
    0x35B7C80: "+0x110 B-tree remove_kv_tracking (0x371249f)",
    0x35A6010: "+0x110 B-tree leaf remove (0x35b7eed)",
}

CONTROLS = (
    ("mode_2_compare_3", 0x3C3516B, 0x02, 0x03),            # 0x3c34fd0: cmpq $0x2,%r12 -> $0x3
    ("checked_mode_1", 0x42217BC, 0x00, 0x01),              # 0x4221510: cmpq $0x0,0x70(%rsp) -> $0x1
    ("lockup_date_unsigned", 0x42218C2, 0x9F, 0x97),        # setg -> seta on the locked-until date
    ("lockup_nanos_strict", 0x42218DF, 0x76, 0x72),         # jbe -> jb on the nanoseconds
    ("min_self_strict", 0x4221907, 0x83, 0x87),             # jae -> ja, remaining vs minimum
    ("disable_threshold_strict", 0x3C3586A, 0x83, 0x87),    # 0x3c35869 jae -> ja vs [state+0x308]
    ("disable_value_0", 0x3C35874, 0x01, 0x00),             # movb $0x1,0x18(%r12) -> $0x0
    ("record_epoch_inverted", 0x42219A2, 0x75, 0x74),       # jne -> je, record last epoch
    ("delegation_row_kept", 0x4221817, 0x75, 0xEB),         # jne -> jmp, zero delegation row not removed
    ("active_min_inverted", 0x4225A18, 0x42, 0x47),         # 0x42258d0: cmovb -> cmova
    ("dlg_remove_demotion_never", 0x3CE55EB, 0x20, 0x00),   # 0x3ce53d0: cmpq $0x20,len -> $0
    ("vals_remove_demotion_never", 0x3CE8C57, 0x20, 0x00),  # 0x3ce8a30
    ("dlg_inner_remove_demotion_never", 0x3CE5A69, 0x20, 0x00),   # 0x3ce5a20
    ("vals_inner_remove_demotion_never", 0x3CE4CAB, 0x20, 0x00),  # 0x3ce4c60
)


def addr(b):
    return bytes([b]) * 20


def later(secs):
    return dl.jb_time(NOW, secs)


def base(**kw):
    c = dl.base(rows=[])
    c.update(mode=0, arg=0, amount=50, user=0x31, val=0x61, min308=0)
    c.update(kw)
    return c


def cases():
    out = []

    def case(name, **kw):
        out.append((name, base(**kw)))

    old = later(-86_400)
    # mode 0: checked undelegate (0x4221510 tests [block+0] == 0 at 0x42217b7)
    case("u0_basic")
    case("u0_whole_row", amount=200)
    case("u0_zero_amount", amount=0)
    case("u0_insufficient", amount=201)
    case("u0_no_user_row", user=0x32)
    case("u0_no_inner_row", val=0x62)
    case("u0_unknown_validator", val=0x63)
    case("u0_no_history", rounds=[])
    case("u0_lockup_active", dlg={0x31: {0x61: (200, later(3_600))}})
    case("u0_lockup_equal", dlg={0x31: {0x61: (200, NOW)}})
    case("u0_lockup_nanos_after", dlg={0x31: {0x61: (200, (NOW[0], NOW[1], NOW[2] + 1))}})
    case("u0_lockup_nanos_before", dlg={0x31: {0x61: (200, (NOW[0], NOW[1], NOW[2] - 1))}})
    case("u0_lockup_secs_after", dlg={0x31: {0x61: (200, (NOW[0], NOW[1] + 1, 0))}})
    case("u0_lockup_day_after", dlg={0x31: {0x61: (200, (NOW[0] + 1, 0, 0))}})
    case("u0_lockup_negative_year", dlg={0x31: {0x61: (200, (-400, 0, 0))}})
    case("u0_min_self_met", arg=150, amount=50)
    case("u0_min_self_short", arg=151, amount=50)
    case("u0_min_self_whole", arg=1, amount=200)
    case("u0_lockup_before_min_self", arg=1_000, dlg={0x31: {0x61: (200, later(60))}})
    case("u0_insufficient_before_lockup", amount=201, dlg={0x31: {0x61: (200, later(60))}})
    case("u0_record_previous_epoch", vals={0x61: (300, {0x31: (200, 50, 100)}), 0x62: (0, {})})
    case("u0_record_epoch_min_kept", vals={0x61: (300, {0x31: (200, 20, 200)}), 0x62: (0, {})})
    case("u0_record_missing", vals={0x61: (300, {0x32: (100, 100, 200)}), 0x62: (0, {})})
    case("u0_validator_row_missing", vals={0x62: (0, {})})
    case("u0_total_saturates", vals={0x61: (10, {0x31: (200, 50, 200)}), 0x62: (0, {})})
    case("u0_record_saturates", vals={0x61: (300, {0x31: (20, 20, 200)}), 0x62: (0, {})})
    case("u0_whole_row_other_records", amount=200,
         vals={0x61: (300, {0x31: (200, 50, 200), 0x32: (100, 100, 200)}), 0x62: (0, {})})
    case("u0_whole_row_other_validator", amount=200, dlg={0x31: {0x61: (200, old), 0x62: (9, old)}})
    case("u0_no_balance_row", balances={0x32: 2_000})
    case("u0_balance_saturates", balances={0x31: U64 - 10})
    case("u0_balance_lockup_kept", lockups={0x31: later(3_600)})
    case("u0_active_saturates", active={0x61: (10, 30), 0x62: (20, 7_000)})
    case("u0_active_epoch_min", active={0x61: (5_000, 5_000), 0x62: (20, 7_000)})
    case("u0_runtime_disabled", runtime={0x61: 1, 0x62: 0})
    case("u0_profile_disabled", profiles={0x61: 1, 0x62: 0})
    case("u0_runtime_missing", runtime={0x62: 0})
    case("u0_pending_ignored", pending={0x31: 5_000})
    case("u0_chain_mainnet", chain=3)
    # self-undelegation: user == validator, [state+0x308] threshold, +0x288 flag at value +0x18
    selfd = dict(dlg={0x31: {0x61: (200, old)}, 0x61: {0x61: (400, old)}},
                 vals={0x61: (600, {0x31: (200, 50, 200), 0x61: (400, 400, 200)}), 0x62: (0, {})})
    case("self_above_threshold", user=0x61, amount=50, min308=300, **selfd)
    case("self_at_threshold", user=0x61, amount=100, min308=300, **selfd)
    case("self_below_threshold", user=0x61, amount=101, min308=300, **selfd)
    case("self_whole_row", user=0x61, amount=400, min308=0, **selfd)
    case("self_whole_row_threshold", user=0x61, amount=400, min308=1, **selfd)
    case("self_threshold_zero", user=0x61, amount=100, min308=0, **selfd)
    case("self_runtime_missing", user=0x61, amount=400, min308=1, runtime={0x62: 0}, **selfd)
    case("self_already_disabled", user=0x61, amount=101, min308=300, runtime={0x61: 1, 0x62: 0}, **selfd)
    case("self_refused_no_disable", user=0x61, amount=401, min308=300, **selfd)
    case("self_min_self_short", user=0x61, amount=100, arg=301, min308=0, **selfd)
    case("self_other_user_no_disable", user=0x31, amount=200, min308=10_000, **selfd)
    # mode 1 and other non-zero, non-2 modes: no lockup and no minimum (0x42217b7 tests == 0 only)
    case("u1_lockup_active", mode=1, dlg={0x31: {0x61: (200, later(3_600))}})
    case("u1_min_ignored", mode=1, arg=U64, amount=50)
    case("u1_insufficient", mode=1, amount=201)
    case("u1_whole_row", mode=1, amount=200)
    case("u1_self_below_threshold", mode=1, user=0x61, amount=101, min308=300, **selfd)
    case("u3_unchecked", mode=3, arg=U64, dlg={0x31: {0x61: (200, later(3_600))}})
    case("uff_unchecked", mode=U64, arg=U64, dlg={0x31: {0x61: (200, later(3_600))}})
    # mode 2 with the lockup byte clear (TokenDelegate delegate): profile flag and lockup apply
    case("d2_lockup_new_row", mode=2, arg=0, user=0x32, amount=100)
    case("d2_lockup_existing_row", mode=2, arg=0, amount=100)
    case("d2_lockup_mainnet", mode=2, arg=0, chain=3, user=0x32, amount=100)
    case("d2_lockup_local", mode=2, arg=0, chain=0, user=0x32, amount=100)
    case("d2_profile_disabled", mode=2, arg=0, profiles={0x61: 1, 0x62: 0})
    case("d2_profile_missing", mode=2, arg=0, profiles={0x62: 0})
    case("d2_runtime_disabled", mode=2, arg=0, runtime={0x61: 1, 0x62: 0})
    case("d2_arg_bit_only", mode=2, arg=0x100, user=0x32, amount=100)
    case("d2_arg_odd", mode=2, arg=3, user=0x32, amount=100)

    # B-tree forms (header word 0 = 0x8000000000000000) of +0x10, +0xd0, +0xf0 and its inner maps,
    # +0x110 and its inner maps, +0x268, +0x288 (layouts of RE-008-i3928-reward-delegation-btree-emulation).
    ring = dict(out)
    for src in ("u0_basic", "u0_whole_row", "u0_whole_row_other_records", "u0_whole_row_other_validator",
                "u0_record_missing", "u0_validator_row_missing", "u0_insufficient", "u0_no_inner_row",
                "u0_lockup_active", "u0_min_self_short", "u0_record_saturates", "self_below_threshold",
                "self_whole_row", "self_runtime_missing", "u1_whole_row", "d2_lockup_new_row",
                "d2_profile_disabled", "d2_lockup_existing_row"):
        out.append(("tree_" + src, dict(ring[src], shapes=bd.TREE_ALL)))

    # >= 32 rows so no entry demotes. "large": 33 filler rows in every touched inner map as well;
    # "outer": filler rows in the outer maps only, so whole-row removals delete a key from a large
    # +0xf0/+0x110 tree. Each large_tree_* row must equal its large_ring_* twin (same contents).
    def large(c, inner):
        c = dict(c)
        c["active"] = {**{0xA0 + i: (1, 1) for i in range(34)}, **c["active"]}
        c["profiles"] = {**{0xA0 + i: 0 for i in range(34)}, **c["profiles"]}
        c["runtime"] = {**{0xA0 + i: 0 for i in range(34)}, **c["runtime"]}
        c["pending"] = {**{0xC0 + i: 1 for i in range(34)}, **c["pending"]}
        fill = 33 if inner else 0
        c["dlg"] = {**{0xC0 + i: {0xA0 + (i % 5): (1, old)} for i in range(34)},
                    **{u: {**{0xA0 + j: (1, old) for j in range(fill)}, **ds} for u, ds in c["dlg"].items()}}
        vals = {0xA0 + i: (1, {0xC0 + i: (1, 1, 200)}) for i in range(34)}
        for v, (total, recs) in c["vals"].items():
            vals[v] = (total, {**{0xC0 + j: (1, 1, 200) for j in range(fill)}, **recs})
        c["vals"] = vals
        return c

    # Exactly 32 rows in the map a removal shrinks: the entries keep the tree (len < 32 is false), the
    # removal leaves 31 and its own threshold test (0x3ce55e8, 0x3ce8c54, 0x3ce5a66, 0x3ce4ca8) applies.
    def edge(c, inner):
        c = dict(c)
        c["dlg"] = {**{0xC0 + i: {0x61: (1, old)} for i in range(32 - len(c["dlg"]))}, **c["dlg"]}
        c["vals"] = {**{0xA0 + i: (1, {0xC0 + i: (1, 1, 200)}) for i in range(32 - len(c["vals"]))}, **c["vals"]}
        if inner:
            u, v = c["user"], c["val"]
            c["dlg"][u] = {**{0xA0 + j: (1, old) for j in range(32 - len(c["dlg"][u]))}, **c["dlg"][u]}
            total, recs = c["vals"][v]
            c["vals"][v] = (total, {**{0xC0 + j: (1, 1, 200) for j in range(32 - len(recs))}, **recs})
        return c

    for kind, src, inner in (("edge", "u0_whole_row", False), ("edge", "self_whole_row", False),
                             ("edge_inner", "u0_whole_row_other_validator", True),
                             ("edge_inner", "u0_record_saturates", True)):
        out.append(("%s_tree_%s" % (kind, src), dict(edge(ring[src], inner), shapes=bd.TREE_ALL)))
        out.append(("%s_ring_%s" % (kind, src), dict(edge(ring[src], inner), shapes={})))

    for kind, srcs in (("large", ("u0_basic", "u0_whole_row", "u0_whole_row_other_records", "u0_record_missing",
                                  "u0_no_inner_row", "self_below_threshold", "self_whole_row",
                                  "d2_lockup_new_row")),
                       ("outer", ("u0_whole_row", "u0_whole_row_other_validator", "u0_record_saturates",
                                  "self_whole_row", "u1_whole_row"))):
        for src in srcs:
            out.append(("%s_tree_%s" % (kind, src), dict(large(ring[src], kind == "large"), shapes=bd.TREE_ALL)))
            out.append(("%s_ring_%s" % (kind, src), dict(large(ring[src], kind == "large"), shapes={})))
    return out


# ---------------------------------------------------------------- harness

def block(h, c):
    """The 0x50-byte argument block 0x3c37ae0 fills at 0x3c38178..0x3c381da: mode +0, u64 +8
    (minimum self-delegation in mode 0, lockup byte in mode 2), amount +0x10, now +0x18,
    user +0x24, validator +0x38, chain byte +0x4c."""
    mem = h.m.memory
    at = h.alloc(0x50)
    data = struct.pack("<QQQ", c["mode"], c["arg"], c["amount"]) + jb.time_bytes(c["now"])
    data += addr(c["user"]) + addr(c["val"]) + bytes([c["chain"]]) + b"\xee" * 3
    assert len(data) == 0x50
    mem.put_bytes(at, data)
    return at


def run_case(image, c, patches=None):
    h = bd.Harness(image, patches)
    h.m.real = frozenset(set(h.m.real) | set(REAL))
    mem = h.m.memory
    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    bd.build_state(h, c, st)
    mem.put_bytes(st + MIN_SELF_308, struct.pack("<Q", c["min308"]))
    out = h.alloc(0x70)
    mem.put_bytes(out, b"\xcc" * 0x70)
    if h.m.run(DELEGATE[0], {RDI: out, RSI: st, RDX: block(h, c)}) != out:
        raise Halt("return value is not the status pointer")
    status = "%#x" % mem.read(out, 2)
    post = bd.post_state(h, st)
    flags = ["%02x:%d" % (k[0], v[0x18]) for k, v in bd.read_map(mem, st + 0x288, "runtime")[1]]
    post += ";runtime=" + ("+".join(flags) or "-")
    return status, post, ";".join(h.shapes_after)


def fmt_inputs(c):
    return dl.fmt_inputs(c) + ";call=%d:%d:%d:%02x:%02x;min308=%d;shapes=%s" % (
        c["mode"], c["arg"], c["amount"], c["user"], c["val"], c["min308"], bd.fmt_shapes(c))


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            status, post, shapes = run_case(image, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            status, post, shapes = "halt", str(error).replace("\t", " "), "-"
        lines.append("\t".join([name, fmt_inputs(c), status, post, shapes]))
    return "\n".join(lines) + "\n"


def check_static(image):
    for start, end in (DELEGATE, UNDELEGATE, SUB_ACTIVE):
        if image.exact_fde(start) != (start, end):
            raise SystemExit("FAIL: FDE of %#x is not %#x..%#x" % (start, end))
    for start in REAL:
        image.exact_fde(start)
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return {s: len(rd.decode_body(image, s, e)) for s, e in (DELEGATE, UNDELEGATE, SUB_ACTIVE)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    if args.only:
        for name, c in cases():
            if name == args.only:
                print("\n".join(run_case(image, c)))
        return
    counts = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    rows = {r[0]: r for r in body}
    twins = 0
    for r in body:
        for kind in ("large", "outer", "edge", "edge_inner"):
            if r[0].startswith(kind + "_tree_"):
                twin = rows[kind + "_ring_" + r[0][len(kind) + 6:]]
                if r[2:4] != twin[2:4]:
                    raise SystemExit("FAIL: %s differs from its ring twin" % r[0])
                twins += 1
    statuses = {}
    for row in body:
        statuses[row[2]] = statuses.get(row[2], 0) + 1
    print("target %s" % SHA256)
    print("cases %d; statuses %s" % (len(body), ", ".join("%s x%d" % kv for kv in sorted(statuses.items()))))
    for start, end in (DELEGATE, UNDELEGATE, SUB_ACTIVE):
        seen = sum(1 for va in rd.SEEN if start <= va < end)
        print("%#x..%#x instructions executed %d of %d" % (start, end, seen, counts[start]))
    entered = sorted(s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN))
    print("tree rows equal to their ring twins: %d" % twins)
    print("added callees entered %d of %d" % (len(entered), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-30s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
