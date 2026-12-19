#!/usr/bin/env python3
"""RE-010 #3924: node #115 signer lookup 0x3c3d240 (slot 0x64e4f18), interpreted on staking maps.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
This re-derives every claim of README.md:

* the exact FDE extents of 0x3c3d240 (573 bytes) and of the B-tree iterator step 0x37c8560 (540 bytes), the only
  direct call, and the witness instructions (storage selector, signer offsets 0x54 / 0x3c, the key copy);
* cases.tsv: every scenario builds the validator map at state +0xd0 in one of its storage forms (compact
  VecDeque rows with and without wrap-around, one B-tree leaf, B-trees of height 1 and 2) and runs 0x3c3d240 with
  0x37c8560 interpreted as well (nothing is stubbed except the iterator's panic slot, which must not be reached);
* corruption controls: each patched byte must change the table.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-signer-lookup-order/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image  # noqa: E402

TABLE = HERE / "cases.tsv"
START, SIZE = 0x3C3D240, 573
NEXT, NEXT_SIZE = 0x37C8560, 540
LOOKUP_SLOT = 0x64E4F18
PANIC_SLOT = 0x64DF830          # Iter::next unwrap-on-None panics; must not be reached
TREE_TAG = 0x8000000000000000   # +0xd0: i64::MIN selects tree storage (neg overflows, jno not taken)
ROW = 0x70                      # compact row: key [u8; 20], 4 padding bytes, value 0x58 bytes
VALUE = 0x58
SIGNER_IN_VALUE = 0x3C          # row +0x54 = value +0x3c
LEAF, INTERNAL = 0x4B0, 0x510   # B-tree node: parent +0, vals +8, keys +0x3d0, parent_idx +0x4ac, len +0x4ae,
VALS, KEYS, PIDX, LEN, EDGES = 0x8, 0x3D0, 0x4AC, 0x4AE, 0x4B0   # edges +0x4b0 (internal nodes only)
WITNESS = {
    0x3C3D251: "488b86d0000000",     # mov 0xd0(%rsi),%rax          storage word
    0x3C3D25B: "48f7d9712b",         # neg %rcx; jno                only i64::MIN overflows: tree storage
    0x3C3D2CF: "486bd170",           # imul $0x70,%rcx,%rdx         compact row stride
    0x3C3D345: "f30f6f4254",         # movdqu 0x54(%rdx),%xmm0      row signer bytes 0..16
    0x3C3D353: "660f6e4264",         # movd 0x64(%rdx),%xmm0        row signer bytes 16..20
    0x3C3D373: "0f84e2000000",       # je found                     stop at the first equal row
    0x3C3D3C3: "e898b1b8ff",         # call 0x37c8560               B-tree Iter::next (key in rax, value in rdx)
    0x3C3D3D1: "f30f6f423c",         # movdqu 0x3c(%rdx),%xmm0      value signer bytes 0..16
    0x3C3D3DF: "660f6e424c",         # movd 0x4c(%rdx),%xmm0        value signer bytes 16..20
    0x3C3D3FC: "745d",               # je found                     stop at the first equal value
    0x3C3D45B: "8b4810894b11f30f6f00f30f7f4301b001",   # copy the 20 key bytes to out+1; mov $1,%al
    0x3C3D46C: "8803",               # mov %al,(%rbx)               out byte 0 (also 0 on a miss)
}
CONTROLS = (
    ("storage_selector_swapped", 0x3C3D25E, 0x71, 0x70),   # jno -> jo
    ("row_signer_offset_0x40", 0x3C3D349, 0x54, 0x40),      # compact rows compare row +0x40 (value +0x28)
    ("row_tail_offset_0x60", 0x3C3D357, 0x64, 0x60),        # compact rows: last 4 signer bytes from +0x60
    ("row_return_on_mismatch", 0x3C3D374, 0x84, 0x85),      # je -> jne
    ("tree_signer_offset_0x28", 0x3C3D3D5, 0x3C, 0x28),     # tree values compare value +0x28
    ("tree_tail_offset_0x48", 0x3C3D3E3, 0x4C, 0x48),       # tree values: last 4 signer bytes from +0x48
    ("tree_return_on_mismatch", 0x3C3D3FC, 0x74, 0x75),     # je -> jne
    ("found_flag_0", 0x3C3D46B, 0x01, 0x00),                # mov $1,%al -> $0
)

OUT, USER_AT, STATE, AREA = HEAP_BASE + 0x100, HEAP_BASE + 0x200, HEAP_BASE + 0x1000, HEAP_BASE + 0x10000
USER = bytes(range(0x31, 0x45))
OTHER = bytes(range(0x51, 0x65))


def flip(i):
    return USER[:i] + bytes([USER[i] ^ 0x01]) + USER[i + 1:]


SIGNERS = {"user": USER, "other": OTHER, "user^0": flip(0), "user^15": flip(15), "user^16": flip(16),
           "user^19": flip(19)}


def key(name):
    """V01..V99 sort in numeric order under memcmp; 'USER' is the user's own address used as a validator key."""
    if name == "USER":
        return USER
    i = int(name[1:])
    return bytes([0x10 + i]) + bytes((0xB0 + j) & 0xFF for j in range(19))


def value(k, signer):
    """0x58-byte value: deterministic filler, the signer at +0x3c, and the user's address at +0x00 and +0x28 as
    decoys whenever the signer is not the user (an offset control must find them)."""
    v = bytearray((0x20 + i + 7 * k[0]) & 0xFF for i in range(VALUE))
    if signer != USER:
        v[0x00:0x14] = USER
        v[0x28:0x3C] = USER
    v[SIGNER_IN_VALUE:SIGNER_IN_VALUE + 20] = signer
    return bytes(v)


def entries(spec):
    """'V01=user,V02=other' -> [(key, signer)] in the given order."""
    if not spec:
        return []
    out = []
    for item in spec.split(","):
        k, s = item.split("=")
        out.append((k, s))
    return out


def run_of(n, sig, **extra):
    return ",".join("V%02d=%s" % (i + 1, extra.get("V%02d" % (i + 1), sig)) for i in range(n))


# name, entries (key order unless the name says unsorted), forms
SORTED = (
    ("empty", ""),
    ("one_user", "V01=user"),
    ("one_other", "V01=other"),
    ("one_user_byte0_differs", "V01=user^0"),
    ("one_user_byte15_differs", "V01=user^15"),
    ("one_user_byte16_differs", "V01=user^16"),
    ("one_user_byte19_differs", "V01=user^19"),
    ("user_is_key_not_signer", "USER=other"),
    ("two_user", "V01=user,V02=user"),
    ("two_second_user", "V01=other,V02=user"),
    ("three_last_two_user", "V01=other,V02=user,V03=user"),
    ("six_last_user", run_of(6, "other", V06="user")),
    ("seven_none", run_of(7, "other")),
    ("seven_middle_user", run_of(7, "other", V04="user")),
    ("thirteen_last_user", run_of(13, "other", V13="user")),
    ("thirteen_v07_v12_user", run_of(13, "other", V07="user", V12="user")),
    ("thirteen_first_last_user", run_of(13, "other", V01="user", V13="user")),
    ("twentyfive_v11_v20_user", run_of(25, "other", V11="user", V20="user")),
    ("twentyfive_v20_user", run_of(25, "other", V20="user")),
    ("twentyfive_none", run_of(25, "other")),
)
# Storage-order probes: compact rows not in key order. L1Map keeps its rows sorted (binary-search insertion,
# src/node115-base/src/l1_map.rs), so these are not reachable through it; they show what "first" means.
UNSORTED = (
    ("unsorted_v02_v01_user", "V02=user,V01=user"),
    ("unsorted_v03_v01_v02_user", "V03=user,V01=other,V02=user"),
)
HEADER = "scenario\tsorted\tform\tshape\tentries\tresult\tout_tail"


def need(h):
    return 1 if h == 0 else 2 * need(h - 1) + 1


class Heap:
    def __init__(self, m):
        self.m = m
        self.at = AREA

    def take(self, size, fill=0x5A):
        addr = self.at
        self.at += (size + 0xF) & ~0xF
        self.m.memory.put_bytes(addr, bytes([fill]) * size)
        return addr


def build(heap, items, height):
    """A B-tree node of `height` holding `items` (key-order list) in order; returns its address."""
    m = heap.m
    if height == 0:
        if not 1 <= len(items) <= 11:
            raise SystemExit("leaf size %d" % len(items))
        node = heap.take(LEAF)
        children, seps = [], items
    else:
        n = len(items)
        c = 3 if (n - 2) // 3 >= need(height - 1) else 2
        if (n - (c - 1)) // c < need(height - 1):
            raise SystemExit("too few items for height %d" % height)
        base, extra = divmod(n - (c - 1), c)
        sizes = [base + (1 if i < extra else 0) for i in range(c)]
        children, seps, pos = [], [], 0
        for i, s in enumerate(sizes):
            children.append(build(heap, items[pos:pos + s], height - 1))
            pos += s
            if i < c - 1:
                seps.append(items[pos])
                pos += 1
        node = heap.take(INTERNAL)
    w = m.memory.write
    w(node, 8, 0)
    w(node + LEN, 2, len(seps))
    for i, (k, s) in enumerate(seps):
        kb, sb = key(k), SIGNERS[s]
        m.memory.put_bytes(node + KEYS + 20 * i, kb)
        m.memory.put_bytes(node + VALS + VALUE * i, value(kb, sb))
    for i, child in enumerate(children):
        w(node + EDGES + 8 * i, 8, child)
        w(child, 8, node)
        w(child + PIDX, 2, i)
    return node


def forms(n, sorted_rows):
    out = [("rows", (max(n, 1) + 3, 0))]
    if n >= 2:
        cap = n + 3
        out.append(("rows_wrapped", (cap, cap - max(1, n // 2))))
    if not sorted_rows:
        return out
    if 1 <= n <= 11:
        out.append(("tree", 0))
    if n >= 3:
        out.append(("tree", 2 if n >= need(2) else 1))
    if n == 0:
        out.append(("tree", None))   # no root
    return out


def run(image, scenario, sorted_rows, form, patches=None):
    name, spec = scenario
    items = entries(spec)
    kind, shape = form
    m = Machine(image, patches)
    m.memory.reset()
    m.memory.statics[PANIC_SLOT] = image.relative()[PANIC_SLOT]
    m.real = frozenset({NEXT})

    def panic(mm):
        raise Halt("iterator panic")

    m.slots = {image.relative()[PANIC_SLOT]: panic}
    heap = Heap(m)
    w = m.memory.write
    m.memory.put_bytes(STATE, bytes([0x77]) * 0x200)
    m.memory.put_bytes(USER_AT, USER)
    m.memory.put_bytes(OUT, bytes([0xEE]) * 0x20)
    if kind == "tree":
        w(STATE + 0xD0, 8, TREE_TAG)
        if shape is None:
            w(STATE + 0xD8, 8, 0)
            w(STATE + 0xE0, 8, 0)
            w(STATE + 0xE8, 8, 0)
            shape_txt = "no_root"
        else:
            root = build(heap, items, shape)
            w(STATE + 0xD8, 8, root)
            w(STATE + 0xE0, 8, shape)
            w(STATE + 0xE8, 8, len(items))
            shape_txt = "height=%d" % shape
    else:
        cap, head = shape
        buf = heap.take(cap * ROW, 0x6B)
        for i, (k, s) in enumerate(items):
            row = buf + ((head + i) % cap) * ROW
            kb = key(k)
            m.memory.put_bytes(row, kb + bytes([0x5A]) * 4 + value(kb, SIGNERS[s]))
        w(STATE + 0xD0, 8, cap)
        w(STATE + 0xD8, 8, buf)
        w(STATE + 0xE0, 8, head)
        w(STATE + 0xE8, 8, len(items))
        shape_txt = "cap=%d,head=%d" % (cap, head)
    ret = m.run(START, {RDI: OUT, RSI: STATE, RDX: USER_AT})
    if ret != OUT:
        raise Halt("return value is not the out pointer")
    flag = m.memory.read(OUT, 1)
    names = {key(k): k for k, _ in items}
    if flag == 1:
        got = m.memory.bytes_at(OUT + 1, 20)
        result = "some:%s" % names.get(got, "?" + got.hex())
        tail = m.memory.bytes_at(OUT + 21, 0x20 - 21)
    elif flag == 0:
        result = "none"
        tail = m.memory.bytes_at(OUT + 1, 0x20 - 1)
    else:
        result = "flag%#x" % flag
        tail = m.memory.bytes_at(OUT + 1, 0x20 - 1)
    tail_txt = "untouched" if set(tail) == {0xEE} else "written"
    return [name, "1" if sorted_rows else "0", kind, shape_txt, spec or "-", result, tail_txt]


def table(image, patches=None):
    lines = [HEADER]
    for group, sorted_rows in ((SORTED, True), (UNSORTED, False)):
        for scenario in group:
            for form in forms(len(entries(scenario[1])), sorted_rows):
                try:
                    lines.append("\t".join(run(image, scenario, sorted_rows, form, patches)))
                except Halt as e:
                    lines.append("%s\t%s\thalt:%s" % (scenario[0], form[0], e))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    for start, size in ((START, SIZE), (NEXT, NEXT_SIZE)):
        s, e = image.exact_fde(start)
        if s != start or e - s != size:
            raise SystemExit("FDE %#x: %#x..%#x" % (start, s, e))
    print("FDE extents: 0x3c3d240 %d bytes, 0x37c8560 %d bytes" % (SIZE, NEXT_SIZE))
    rel = image.relative()
    if rel.get(LOOKUP_SLOT) != START:
        raise SystemExit("slot %#x -> %#x" % (LOOKUP_SLOT, rel.get(LOOKUP_SLOT, 0)))
    print("RELATIVE slot 0x64e4f18 -> 0x3c3d240; iterator panic slot 0x64df830 -> %#x" % rel[PANIC_SLOT])
    rows = decode_range(image, START, START + SIZE)
    direct = sorted({r.target for r in rows if r.op == "call"})
    indirect = [r for r in rows if r.op in ("calli", "jmpi")]
    if direct != [NEXT] or indirect:
        raise SystemExit("calls: %s, %d indirect" % ([hex(c) for c in direct], len(indirect)))
    print("instructions: %d; only call: 0x37c8560 (no indirect calls)" % len(rows))
    blob = image.blob
    for va, hexes in WITNESS.items():
        want = bytes.fromhex(hexes)
        off = image.offset(va)
        if blob[off:off + len(want)] != want:
            raise SystemExit("witness bytes differ at %#x" % va)
    print("witness instructions:", len(WITNESS))
    text = table(image)
    if "halt:" in text:
        raise SystemExit("a scenario halted:\n" + text)
    for name, va, old, new in CONTROLS:
        off = image.offset(va)
        if blob[off] != old:
            raise SystemExit("control %s: byte at %#x is %#x" % (name, va, blob[off]))
        mutated = table(image, {va: new})
        changed = sum(1 for x, y in zip(text.splitlines(), mutated.splitlines()) if x != y)
        if not changed:
            raise SystemExit("control %s undetected" % name)
        print("control %-26s %#x: %#04x -> %#04x changes %d rows" % (name, va, old, new, changed))
    body = text.splitlines()[1:]
    print("rows: %d (%d sorted, %d storage-order probes); some: %d, none: %d" % (
        len(body), sum(r.split("\t")[1] == "1" for r in body), sum(r.split("\t")[1] == "0" for r in body),
        sum("\tsome:" in r for r in body), sum("\tnone\t" in r for r in body)))
    if args.write:
        TABLE.write_text(text)
        print("wrote", TABLE.relative_to(ROOT))
    elif TABLE.read_text() != text:
        raise SystemExit("cases.tsv differs from the derived table")
    else:
        print("cases.tsv matches")


if __name__ == "__main__":
    main()
