#!/usr/bin/env python3
"""Run the node #115 TokenDelegate front end 0x2c68bb0 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, 0x2c68bb0..0x2c68e80 entered with an exchange whose staking state sits at
+0xd88. It chooses the mode of 0x3c34fd0 from the raw byte; for a validator undelegating from
itself it reads the registration time (slot 0x64e7e78 -> 0x3c3a0b0), the per-chain protected set
(slot 0x64e7e80 -> 0x46f40b0 / 0x64e5be8 -> 0x46f3fc0, set search 0x243c970) and the one-Julian-year
deadline (slot 0x64e7e88 -> 0x3d66200). 0x3c34fd0 and everything below it run on target bytes as in
RE-008-i3928-undelegate-emulation (imported, pinned by its MANIFEST). The protected sets are fixture
values put behind the four lazy statics with their state word 0 (the initialiser is not run). The
binary is never executed.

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

from x86_115 import R8, R9, RCX, RDI, RDX, RSI, SHA256, Halt, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# RE-008-i3928-undelegate-emulation: cases' base state, REAL set, post-state (it imports the B-tree
# and ring delegation packets, the distribution packet and the jailing-body packet).
ue = _load("undelegate_emulation", "RE-008-i3928-undelegate-emulation/emulate.py")
bd, dl, rd, jb = ue.bd, ue.dl, ue.rd, ue.jb

FRONT = (0x2C68BB0, 0x2C68E80)
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tinputs\tstatus\tpost\tshapes"
U64 = (1 << 64) - 1
NOW = dl.NOW
STATE = 0xD88            # leaq 0xd88(%r13),%rsi at 0x2c68c5a / 0x2c68d4c
EX_NOW = 0x60            # 0x2c68c69..0x2c68c78, 0x2c68e46..0x2c68e60
EX_TOKEN = 0x80          # cmpl $0x1 at 0x2c68bd1
EX_CHAIN = 0xB9A         # 0x2c68c61, 0x2c68d9d
EX_REQUIRED = 0x1090     # 0x2c68dbb; equals [state+0x308] (0xd88 + 0x308)
# Lazy per-chain sets: chain 1 -> 0x64fdb50, 2 -> 0x64fdb70 (jump table 0x7d92d4 of 0x46f3fc0),
# 3 -> 0x64fdb90 (0x46f40b0); the state word is 0x18 above each header.
SETS = {1: 0x64FDB50, 2: 0x64FDB70, 3: 0x64FDB90}
PANIC = 0x1680E80        # slot 0x64df6b8, called at 0x46f4031 for chain byte 0

REAL = {
    0x2C68BB0: "TokenDelegate front end",
    0x2C94F00: "status record drop (0x2c68bea)",
    0x3C3A0B0: "registration time from +0x288 (slot 0x64e7e78)",
    0x46F40B0: "per-chain protected set, chain 3 (slot 0x64e7e80)",
    0x46F3FC0: "per-chain protected set, chains 0..2 (slot 0x64e5be8)",
    0x243C970: "BTreeSet<[u8; 20]> search (0x2c68db1)",
    0x3D66200: "deadline = time + f64 seconds (slot 0x64e7e88)",
}
SLOTS = {0x64E7E70: 0x3C34FD0, 0x64E7E78: 0x3C3A0B0, 0x64E7E80: 0x46F40B0, 0x64E5BE8: 0x46F3FC0,
         0x64E7E88: 0x3D66200, 0x64DF6B8: PANIC}

CONTROLS = (
    ("token_flag_2", 0x2C68BD3, 0x01, 0x02),            # cmpl $0x1,%eax -> $0x2
    ("raw_1_compare_2", 0x2C68BFE, 0x01, 0x02),         # cmpl $0x1,%eax -> $0x2 (undelegate byte)
    ("unchecked_mode_2", 0x2C68C56, 0x01, 0x02),        # movl $0x1,%ecx -> $0x2
    ("deadline_date_unsigned", 0x2C68E4F, 0x9C, 0x92),  # setl -> setb on the deadline date
    ("deadline_nanos_inverted", 0x2C68E69, 0x82, 0x83), # jb -> jae on the nanoseconds
    ("protected_ignored", 0x2C68DB9, 0x74, 0xEB),       # je -> jmp: membership never applies
)


class Panic(Exception):
    pass


def addr(b):
    return bytes([b]) * 20


def later(t, secs):
    return dl.jb_time(t, secs)


def base(**kw):
    c = ue.base()
    c.pop("mode")
    c.pop("arg")
    c.pop("min308")
    c.update(raw=1, token=1, req=0, reg={0x61: (738_000, 0, 0), 0x62: (738_000, 0, 0)}, sets={})
    c.update(kw)
    return c


def cases():
    out = []

    def case(name, **kw):
        out.append((name, base(**kw)))

    year = 31_557_600
    reg = (738_000, 0, 0)
    dead = later(reg, year)             # 738365.21600.0
    unlocked = (737_000, 0, 0)
    selfd = dict(dlg={0x31: {0x61: (200, unlocked)}, 0x61: {0x61: (400, unlocked)}},
                 vals={0x61: (600, {0x31: (200, 50, 200), 0x61: (400, 400, 200)}), 0x62: (0, {})}, user=0x61)
    case("token_missing", token=0)
    case("token_flag_2", token=2)
    case("zero_amount", amount=0)
    case("zero_amount_token_missing", amount=0, token=0)
    case("delegate_raw_0", raw=0, user=0x32, amount=100)
    case("delegate_raw_0_existing", raw=0, amount=100)
    case("delegate_raw_0_profile_disabled", raw=0, profiles={0x61: 1, 0x62: 0})
    case("undelegate_other_user", raw=1)
    case("undelegate_other_user_locked", raw=1, dlg={0x31: {0x61: (200, later(NOW, 60))}})
    case("undelegate_other_user_required_ignored", raw=1, req=10_000)
    case("unchecked_raw_2", raw=2, dlg={0x31: {0x61: (200, later(NOW, 60))}})
    case("unchecked_raw_ff", raw=0xFF, dlg={0x31: {0x61: (200, later(NOW, 60))}})
    # validator undelegating from itself: requirement [exchange+0x1090] until registration + 365.25 d
    for ch in (1, 2, 3):
        case("self_young_chain%d" % ch, chain=ch, amount=150, req=300, now=later(dead, -1), **selfd)
    case("self_young_met", amount=100, req=300, now=later(dead, -1), **selfd)
    case("self_deadline_equal", amount=150, req=300, now=dead, **selfd)
    case("self_deadline_nanos_before", amount=150, req=300, now=(dead[0], dead[1], 1), **selfd)
    case("self_deadline_secs_after", amount=150, req=300, now=later(dead, 1), **selfd)
    case("self_old_day_after", amount=150, req=300, now=later(dead, 86_400), **selfd)
    case("self_old_whole_row", amount=400, req=300, now=later(dead, 86_400), **selfd)
    case("self_old_requirement_zero", amount=400, req=0, now=later(dead, 86_400), **selfd)
    case("self_unregistered", amount=150, req=300, runtime={0x62: 0}, **selfd)
    case("self_unknown_everywhere", amount=150, req=300, runtime={0x62: 0}, val=0x63, user=0x63,
         dlg=selfd["dlg"], vals=selfd["vals"])
    case("self_registration_leap_nanos", amount=150, req=300, now=later(dead, 1),
         reg={0x61: (738_000, 0, 1_500_000_000), 0x62: reg}, **selfd)
    case("self_registration_far_future", amount=150, req=300,
         reg={0x61: (95_745_000, 0, 0), 0x62: reg}, **selfd)
    case("self_registration_negative_year", amount=150, req=300, reg={0x61: (-800, 0, 0), 0x62: reg}, **selfd)
    # per-chain protected sets: the requirement applies after the year when the validator is listed
    for ch in (1, 2, 3):
        for listed in (1, 2, 3):
            case("protected_chain%d_set%d" % (ch, listed), chain=ch, amount=150, req=300,
                 now=later(dead, 86_400), sets={listed: [0x61]}, **selfd)
    case("protected_many_keys", chain=3, amount=150, req=300, now=later(dead, 86_400),
         sets={3: [0x50 + i for i in range(10)] + [0x61]}, **selfd)
    case("protected_young", chain=3, amount=150, req=300, now=later(dead, -1), sets={3: [0x61]}, **selfd)
    case("protected_met", chain=3, amount=100, req=300, now=later(dead, 86_400), sets={3: [0x61]}, **selfd)
    case("chain_local_self", chain=0, amount=150, req=300, now=later(dead, 86_400), **selfd)
    case("chain_local_self_unregistered", chain=0, amount=150, req=300, runtime={0x62: 0}, **selfd)
    case("chain_local_other_user", chain=0, raw=1)
    case("chain_local_delegate", chain=0, raw=0, user=0x32, amount=100)
    # B-tree state maps
    ring = dict(out)
    for src in ("self_young_chain2", "self_old_whole_row", "protected_chain3_set3", "delegate_raw_0",
                "undelegate_other_user_locked", "self_unregistered"):
        out.append(("tree_" + src, dict(ring[src], shapes=bd.TREE_ALL)))
    return out


# ---------------------------------------------------------------- harness

def set_registration(h, st, reg):
    """Write each +0x288 row's registration time (value +0, 12 bytes; 0x3c3a1e1..0x3c3a1ef)."""
    mem = h.m.memory
    w0, buf, head, n = struct.unpack("<QQQQ", mem.bytes_at(st + 0x288, 32))
    if w0 != 1 << 63:
        for i in range(n):
            row = buf + ((head + i) % w0) * 0x30
            k = mem.read(row, 1)
            if k in reg:
                mem.put_bytes(row + 0x14, jb.time_bytes(reg[k]))
        return
    lay = bd.layout("runtime")
    for at, _ in h.tree_nodes["runtime"]:
        for i in range(mem.read(at + lay["len"], 2)):
            k = mem.read(at + lay["keys"] + 0x14 * i, 1)
            if k in reg:
                mem.put_bytes(at + lay["vals"] + 0x1C * i, jb.time_bytes(reg[k]))


def protected_set(h, keys):
    """BTreeSet<[u8; 20]> leaf: parent +0, keys +8 (0x14 each), len u16 +0xe6 (0x243c970)."""
    if not keys:
        return 0
    assert len(keys) <= 11
    at = h.alloc(0xE8, 8)
    h.m.memory.put_bytes(at, bytes(0xE8))
    for i, k in enumerate(sorted(keys)):
        h.m.memory.put_bytes(at + 8 + 0x14 * i, addr(k))
    h.m.memory.write(at + 0xE6, 2, len(keys))
    return at


def run_case(image, c, patches=None):
    h = bd.Harness(image, patches)
    h.m.real = frozenset(set(h.m.real) | set(ue.REAL) | set(REAL))
    mem = h.m.memory

    def panic(m):
        raise Panic("panic %s" % mem.bytes_at(m.regs[RDI], m.regs[RSI]).split(b"\n")[0].decode())

    h.m.slots[PANIC] = panic
    for ch, hdr in SETS.items():
        mem.statics[hdr] = protected_set(h, c["sets"].get(ch, []))
        mem.statics[hdr + 8] = 0
        mem.statics[hdr + 0x18] = 0
    ex = h.alloc(0x1100)
    mem.put_bytes(ex, bytes(0x1100))
    st = ex + STATE
    bd.build_state(h, c, st)
    set_registration(h, st, c["reg"])
    mem.put_bytes(ex + EX_NOW, jb.time_bytes(c["now"]))
    mem.write(ex + EX_TOKEN, 4, c["token"])
    mem.write(ex + EX_CHAIN, 1, c["chain"])
    mem.write(ex + EX_REQUIRED, 8, c["req"])
    user, val = h.alloc(0x14), h.alloc(0x14)
    mem.put_bytes(user, addr(c["user"]))
    mem.put_bytes(val, addr(c["val"]))
    out = h.alloc(0x70)
    mem.put_bytes(out, b"\xcc" * 0x70)
    try:
        if h.m.run(FRONT[0], {RDI: out, RSI: ex, RDX: user, RCX: val, R8: c["amount"], R9: c["raw"]}) != out:
            raise Halt("return value is not the status pointer")
        status = "%#x" % mem.read(out, 2)
    except Panic as p:
        status = str(p).replace(" ", ":", 1)
    post = bd.post_state(h, st)
    flags = ["%02x:%d" % (k[0], v[0x18]) for k, v in bd.read_map(mem, st + 0x288, "runtime")[1]]
    post += ";runtime=" + ("+".join(flags) or "-")
    return status, post, ";".join(h.shapes_after)


def fmt_inputs(c):
    def t(x):
        return rd.tfmt(x)
    return dl.fmt_inputs(c) + ";call=%d:%d:%02x:%02x;token=%d;req=%d;reg=%s;sets=%s;shapes=%s" % (
        c["raw"], c["amount"], c["user"], c["val"], c["token"], c["req"],
        "+".join("%02x:%s" % (k, t(v)) for k, v in sorted(c["reg"].items())) or "-",
        "+".join("%d>%s" % (ch, ",".join("%02x" % k for k in sorted(ks))) for ch, ks in sorted(c["sets"].items()))
        or "-", bd.fmt_shapes(c))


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


def chain_table(image):
    """Chain byte -> lazy set header, from 0x46f3fc0's jump table at 0x7d92d4 (chains 0..2) and
    0x46f40b0 (chain 3): each arm loads its state word with movl disp32(%rip),%eax."""
    out = {}
    for ch in range(3):
        o = image.offset(0x7D92D4 + 4 * ch)
        arm = 0x7D92D4 + struct.unpack("<i", image.blob[o:o + 4])[0]
        code = image.blob[image.offset(arm):image.offset(arm) + 7]
        if code[:2] == b"\x8b\x05":
            out[ch] = arm + 6 + struct.unpack("<i", code[2:6])[0] - 0x18
        else:
            out[ch] = "arm %#x" % arm
    o = image.offset(0x46F40B6)
    out[3] = 0x46F40B6 + 6 + struct.unpack("<i", image.blob[o + 2:o + 6])[0] - 0x18
    return out


def check_static(image):
    if image.exact_fde(FRONT[0]) != FRONT:
        raise SystemExit("FAIL: FDE of %#x is not %#x..%#x" % (FRONT + FRONT))
    for start in REAL:
        image.exact_fde(start)
    rel = image.relative()
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise SystemExit("FAIL: slot %#x is not RELATIVE to %#x" % (slot, target))
    table = chain_table(image)
    if table != {0: "arm 0x46f401e", **SETS}:
        raise SystemExit("FAIL: chain table %r" % table)
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return len(rd.decode_body(image, *FRONT))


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
    count = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    statuses = {}
    for row in body:
        statuses[row[2]] = statuses.get(row[2], 0) + 1
    rows = {r[0]: r for r in body}
    for r in body:
        if r[0].startswith("tree_") and r[2:4] != rows[r[0][5:]][2:4]:
            raise SystemExit("FAIL: %s differs from its ring case" % r[0])
    print("target %s" % SHA256)
    print("chain table %s" % ", ".join("%d -> %s" % (k, v if isinstance(v, str) else hex(v))
                                       for k, v in sorted(chain_table(image).items())))
    print("cases %d; statuses %s" % (len(body), ", ".join("%s x%d" % kv for kv in sorted(statuses.items()))))
    seen = sum(1 for va in rd.SEEN if FRONT[0] <= va < FRONT[1])
    print("%#x..%#x instructions executed %d of %d" % (FRONT + (seen, count)))
    entered = sorted(s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN))
    print("added callees entered %d of %d" % (len(entered), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-26s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
