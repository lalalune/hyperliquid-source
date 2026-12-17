#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 vault follower FDEs for the Rust `vaults` crate.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  follower_equity_projection  0x44ab020..0x44ab49b  -> src/vaults/tests/follower_equity_projection_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M64 = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def s64(value):
    value &= M64
    return (value ^ (1 << 63)) - (1 << 63)


def address(number):
    return number.to_bytes(20, "big")


def lcg(seed):
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


# --------------------------------------------------------------------------- shared B-tree & deque builders
def leaf(count):
    return ("k",) * count


def tree(height, fanout):
    """Every node at each inner level has `fanout` edges separated by single keys."""
    shape = leaf(fanout - 1)
    for _ in range(height):
        shape = (shape,) + ("k", shape) * (fanout - 1)
    return shape


def shape_size(shape):
    return sum(shape_size(part) if isinstance(part, tuple) else 1 for part in shape)


# --------------------------------------------------------------------------- follower_equity_projection
FOL_EQ, FOL_EQ_END = 0x44AB020, 0x44AB49B
DEQUE_BSEARCH, DEQUE_BSEARCH_END = 0x45578E0, 0x4557ACC
AMOUNT_FN = 0x44A9430
MEMCMP_SLOT, MEMCMP_TOKEN = 0x64DFB50, 0x70000010
REPORT_SLOT, REPORT_TARGET = 0x64E4EA8, 0x4524E40
OVERFLOW_LOC = 0x648B9C0

VAULT = x.HEAP_BASE + 0x100
USER_BUF = x.HEAP_BASE + 0x300
CONTEXT = x.HEAP_BASE + 0x400
ARENA_START = x.HEAP_BASE + 0x1000
USED = 0x80000
PARENT_ADDR = 5000


class FollowerEquityRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[MEMCMP_SLOT] = MEMCMP_TOKEN
        self.memory.statics[REPORT_SLOT] = REPORT_TARGET
        self.real = frozenset({DEQUE_BSEARCH})
        self.calls = {AMOUNT_FN: self.amount}
        self.slots = {
            MEMCMP_TOKEN: self.memcmp,
            REPORT_TARGET: self.report,
        }

    def memcmp(self, m):
        n = m.regs[x.RDX]
        a = m.memory.bytes_at(m.regs[x.RDI], n)
        b = m.memory.bytes_at(m.regs[x.RSI], n)
        res = 0
        for x_, y_ in zip(a, b):
            if x_ != y_:
                res = x_ - y_
                break
        m.regs[x.RAX] = res & 0xFFFFFFFF

    def amount(self, m):
        if m.regs[x.RDI] != CONTEXT or len(self.lookups) == len(self.amounts):
            raise x.Halt("unexpected amount lookup")
        m.regs[x.RAX] = self.amounts[len(self.lookups)] & M64
        self.lookups.append(int.from_bytes(m.memory.bytes_at(m.regs[x.RSI], 20), "big"))

    def report(self, m):
        if m.regs[x.RDI] != 0 or m.regs[x.RSI] != OVERFLOW_LOC:
            raise x.Halt("unexpected overflow report args")
        self.overflows += 1

    def alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        if self.arena > x.HEAP_BASE + USED:
            raise x.Halt("arena exhausted")
        return at

    def set_node(self, shape, keys):
        """std::collections::BTreeSet<[u8; 20]> node: parent 0x0, keys 0x8, parent_idx 0xe4, len 0xe6, edges 0xe8."""
        at = self.alloc(0x150)
        memory, count = self.memory, 0
        memory.write(at, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.set_node(part, keys)
                edge = slot // 2
                memory.write(child, 8, at)
                memory.write(child + 0xE4, 2, edge)
                memory.write(at + 0xE8 + 8 * edge, 8, child)
            else:
                memory.put_bytes(at + 8 + 20 * count, address(next(keys)))
                count += 1
        memory.write(at + 0xE6, 2, count)
        return at

    def map_node(self, shape, entries):
        """std::collections::BTreeMap<[u8; 20], FollowerState(48B)> node:
        vals 0x0..0x210 (11*0x30), parent 0x210, keys 0x218..0x2f4 (11*20),
        parent_idx 0x2f4, len 0x2f6, edges 0x2f8..0x358 (12*8)."""
        at = self.alloc(0x360)
        memory, count = self.memory, 0
        memory.write(at + 0x210, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.map_node(part, entries)
                edge = slot // 2
                memory.write(child + 0x210, 8, at)
                memory.write(child + 0x2F4, 2, edge)
                memory.write(at + 0x2F8 + 8 * edge, 8, child)
            else:
                key, share_bits = next(entries)
                memory.write(at + 0x30 * count, 8, share_bits)
                memory.put_bytes(at + 0x218 + 20 * count, address(key))
                count += 1
        memory.write(at + 0x2F6, 2, count)
        return at

    def write_deque(self, entries, cap, head):
        """VecDeque<([u8; 20], FollowerState(48B))> at VAULT+0x50:
        cap (+0x0), ptr (+0x8), head (+0x10), len (+0x18); 72-byte entries (key +0x0, share +0x18)."""
        memory = self.memory
        buf = self.alloc(cap * 72) if cap else 0x1000
        for idx, (key, share_bits) in enumerate(entries):
            slot = (head + idx) % cap
            entry_addr = buf + slot * 72
            memory.put_bytes(entry_addr, address(key))
            memory.write(entry_addr + 0x18, 8, share_bits)
        memory.write(VAULT + 0x50, 8, cap)
        memory.write(VAULT + 0x58, 8, buf)
        memory.write(VAULT + 0x60, 8, head)
        memory.write(VAULT + 0x68, 8, len(entries))

    def write_btree_map(self, entries, shape, height):
        """Map::Large(BTreeMap) at VAULT+0x50: tag i64::MIN (+0x0), root (+0x8), height (+0x10), len (+0x18)."""
        memory = self.memory
        root = self.map_node(shape, iter(entries)) if entries else 0
        memory.write(VAULT + 0x50, 8, 1 << 63)
        memory.write(VAULT + 0x58, 8, root)
        memory.write(VAULT + 0x60, 8, height)
        memory.write(VAULT + 0x68, 8, len(entries))

    def project(self, map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts):
        memory = self.memory
        memory.reset(USED)
        self.arena, self.lookups, self.overflows, self.amounts = ARENA_START, [], 0, amounts
        memory.write(VAULT, 4, mode)
        memory.write(VAULT + 0x08, 8, self.set_node(child_shape, iter(children)) if children else 0)
        memory.write(VAULT + 0x10, 8, child_height)
        memory.write(VAULT + 0x18, 8, len(children))
        if map_spec[0] == "deque":
            _, cap, head = map_spec
            self.write_deque(followers, cap, head)
        else:
            _, map_shape, map_height = map_spec
            self.write_btree_map(followers, map_shape, map_height)
        memory.put_bytes(VAULT + 0x8C, address(parent))
        memory.put_bytes(USER_BUF, address(user))
        raw = self.run(FOL_EQ, {x.RDI: VAULT, x.RSI: USER_BUF, x.RDX: CONTEXT})
        return s64(raw), self.overflows, self.lookups


def fol_eq_cases():
    # 1. Follower map forms: BTreeMap (empty, leaf, height 1, height 2) - hits and misses
    yield ("btree", leaf(0), 0), 10, (), 0, PARENT_ADDR, leaf(0), 0, (), [1000]
    for count in (1, 3, 11):
        entries = tuple((10 * (i + 1), bits(0.1 * (i + 1))) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("btree", leaf(count), 0), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [1_000_000]
    for height, fanout in ((1, 3), (2, 3)):
        sh = tree(height, fanout)
        n = shape_size(sh)
        entries = tuple((10 * (i + 1), bits((i + 1) / (n + 1))) for i in range(n))
        queries = (5, 10, 10 * (n // 3), 10 * (n // 2), 10 * (n // 2) + 5, 10 * n, 10 * n + 5)
        for query in queries:
            yield ("btree", sh, height), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [2_500_000]

    # 2. Follower map forms: VecDeque (empty, unwrapped, wrapped front & wrapped back slices)
    yield ("deque", 4, 0), 10, (), 0, PARENT_ADDR, leaf(0), 0, (), [1000]
    for cap, head, count in ((4, 0, 1), (8, 0, 2), (8, 0, 5), (4, 3, 3), (8, 6, 7), (8, 5, 6)):
        entries = tuple((10 * (i + 1), bits(0.125 * (i + 1))) for i in range(count))
        queries = sorted({5, 10, 10 * (count // 2 + 1), 10 * (count // 2 + 1) + 5, 10 * count, 10 * count + 5})
        for query in queries:
            yield ("deque", cap, head), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [800_000]

    # 3. Relationship modes and inlined BTreeSet child equity walk (heights 0..9, fanouts, overflows)
    single_fol = ((42, bits(0.5)),)
    for mode in (0, 1, 2, 3, 0x102, 0xFFFFFFFF):
        yield ("deque", 4, 0), 42, single_fol, mode, PARENT_ADDR, leaf(2), 0, (1, 2), [600, 400, 30]
    yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, leaf(0), 0, (), [600]
    for count in (1, 2, 5, 11):
        kids = tuple(range(1, count + 1))
        amts = [700 + 13 * i for i in range(count + 1)]
        yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, leaf(count), 0, kids, amts
    for height, fanout in [(1, 2), (1, 6), (1, 12), (2, 3), *((h, 2) for h in range(2, 10))]:
        sh = tree(height, fanout)
        n = shape_size(sh)
        kids = tuple(range(1, n + 1))
        amts = [(700 + 13 * i) * (-1 if i % 4 == 3 else 1) for i in range(n + 1)]
        yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, sh, height, kids, amts
    # Vault itself stored as child + positive/negative signed overflows (including post-saturation delta visible in f64)
    yield ("deque", 4, 0), 42, single_fol, 2, 1, leaf(2), 0, (1, 2), [600, 600, 400]
    yield ("btree", leaf(1), 0), 42, ((42, bits(1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MAX, 1, -(I64_MAX - 100)]
    yield ("btree", leaf(1), 0), 42, ((42, bits(-1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MIN, -1, I64_MAX - 100]
    yield ("deque", 4, 2), 42, ((42, bits(0.5)),), 2, PARENT_ADDR, leaf(3), 0, (1, 2, 3), [I64_MAX, 5, I64_MAX, -(I64_MAX - 200)]
    yield ("deque", 4, 2), 42, ((42, bits(-0.5)),), 2, PARENT_ADDR, leaf(3), 0, (1, 2, 3), [I64_MIN, -5, I64_MIN, I64_MAX - 200]

    # 4. Float share * equity clamping and edge bit patterns
    shares = [
        0, 1 << 63,
        bits(1.0), bits(-1.0), bits(0.5), bits(-0.5), bits(0.25), bits(1.0 / 3.0),
        bits(0.9999999), bits(2.0), bits(-2.0), bits(1e-15), bits(-1e-15),
        bits(1e20), bits(-1e20), bits(1.7976931348623157e308), bits(-1.7976931348623157e308),
        bits(2.2250738585072014e-308), bits(5e-324),
        0x3FEFFFFFFFFFFFFF,  # 1.0 - eps/2
        0x43DFFFFFFFFFFFFF,  # largest f64 < 2^63 (9223372036854774784.0)
        0x43E0000000000000,  # +2^63
        0xC3E0000000000000,  # -2^63
        0x7FF0000000000000,  # +Inf
        0xFFF0000000000000,  # -Inf
        0x7FF8000000000000,  # +qNaN
        0xFFF8000000000000,  # -qNaN
        0x7FF4000000000000,  # sNaN
    ]
    equities = [0, 1, -1, 2, -2, 100, -100, 1_000_000, 1 << 62, -(1 << 62), 9223372036854774784, I64_MAX, I64_MIN]
    for sh_bits in shares:
        for eq in equities:
            yield ("deque", 2, 0), 7, ((7, sh_bits),), 0, PARENT_ADDR, leaf(0), 0, (), [eq]

    # 5. Deterministic LCG random vectors mixing map forms, wrapping, children, and float shares
    rng = lcg(0x115F01)
    for idx in range(120):
        use_btree = bool(idx & 1)
        nfol = 1 + (next(rng) % 7)
        base_keys = sorted({1 + (next(rng) % 50) for _ in range(nfol)})
        entries = tuple((k, next(rng) if (next(rng) % 5 == 0) else bits(((next(rng) % 4000) - 1000) / 1000.0)) for k in base_keys)
        query = base_keys[next(rng) % len(base_keys)] if (idx % 4 != 0) else (1 + (next(rng) % 60))
        if use_btree:
            map_spec = ("btree", leaf(len(entries)), 0)
        else:
            cap = max(2, len(entries) + (next(rng) % 4))
            head = next(rng) % cap
            map_spec = ("deque", cap, head)
        mode = 2 if (idx % 3 == 0) else (idx % 3)
        nkids = (next(rng) % 5) if mode == 2 else (next(rng) % 3)
        kids = tuple(100 + i for i in range(nkids))
        amts = [s64(next(rng)) // (1 << (next(rng) % 40)) for _ in range(1 + nkids)]
        yield map_spec, query, entries, mode, PARENT_ADDR, leaf(nkids), 0, kids, amts


FOL_EQ_HEADER = "map_kind\tuser\tfollowers\tmode\tparent\tchildren\tamounts\tequity_projected\tlookups\toverflows"


def fol_eq_rows(image, patches=None, sink=None):
    rig = FollowerEquityRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts in fol_eq_cases():
        projected, overflows, lookups = rig.project(
            map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts
        )
        is_follower = any(k == user for k, _ in followers)
        expected_lookups = [parent, *(children if mode == 2 else ())] if is_follower else []
        if lookups != expected_lookups:
            raise x.EvidenceError("lookups mismatch for user=%d: got %s want %s" % (user, lookups[:8], expected_lookups[:8]))
        map_kind = "%s:%d:%d" % map_spec if map_spec[0] == "deque" else "btree"
        fol_str = ",".join("%d:%#018x" % (k, b) for k, b in followers) or "-"
        kids_str = ",".join(map(str, children)) or "-"
        amts_str = ",".join(map(str, amounts))
        lookups_str = ",".join(map(str, lookups)) or "-"
        yield "\t".join((map_kind, str(user), fol_str, str(mode), str(parent), kids_str, amts_str,
                         str(projected), lookups_str, str(overflows)))


FOL_EQ_CONTROLS = (  # (va, original, replacement)
    (0x44AB044, 0x81, 0x80),  # jno -> jo: Map::Small (VecDeque) vs Map::Large (BTreeMap) discriminant
    (0x44AB06E, 0x18, 0x19),  # BTreeMap node key offset +0x218 -> +0x219
    (0x44AB0C3, 0x30, 0x38),  # BTreeMap FollowerState stride 0x30 -> 0x38
    (0x44AB128, 0x43, 0x42),  # cmovae -> cmovb: VecDeque ring-buffer wraparound check
    (0x44AB13C, 0x18, 0x20),  # VecDeque entry FollowerState offset +0x18 -> +0x20
    (0x44AB158, 0x8C, 0x8D),  # vault address offset +0x8c -> +0x8d
    (0x44AB16F, 0x02, 0x03),  # relationship parent tag 2 -> 3
    (0x44AB36E, 0x70, 0x71),  # jo -> jno: child equity signed overflow branch
    (0x44AB3B3, 0x3F, 0x3E),  # sar rcx, 0x3f -> 0x3e: saturation sign
    (0x44AB3F7, 0x59, 0x58),  # mulsd -> addsd: share * equity
    (0x44AB41C, 0x7F, 0x7E),  # jg -> jle: non-finite product -> 0 guard
    (0x44AB45B, 0x47, 0x46),  # cmova -> cmovbe: >= 2^63 saturation to i64::MAX
    (0x44AB46C, 0x4E, 0x4F),  # cmovle -> cmovg: max(0, projected) clamp
)


# --------------------------------------------------------------------------- driver
def mutate(image, rows_fn, address_, original, replacement, baseline):
    if image.blob[image.offset(address_)] != original:
        raise x.EvidenceError("control byte moved: %#x (got %#x want %#x)" % (
            address_, image.blob[image.offset(address_)], original))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address_: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address_)
    return {"va": hex(address_), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def run_section(image, name, start, end, header, rows_fn, controls, out_path, write):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    sink = []
    lines = list(rows_fn(image, None, sink))
    body = [row.va for row in x.decode_range(image, start, end)]
    missed = [hex(va) for va in body if va not in sink[0].seen]
    control_results = [mutate(image, rows_fn, *c, lines) for c in controls]
    table = header + "\n" + "\n".join(lines) + "\n"
    if write:
        out_path.write_text(table)
    elif out_path.read_text() != table:
        raise x.EvidenceError("%s rows differ" % out_path)
    offset = image.offset(start)
    return {
        "start": hex(start),
        "end": hex(end),
        "instructions": len(body),
        "executed": len(body) - len(missed),
        "not_executed": missed,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": control_results,
        "rows": {
            "path": str(out_path.relative_to(ROOT)),
            "count": len(lines),
            "sha256": hashlib.sha256(table.encode()).hexdigest(),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if image.exact_fde(DEQUE_BSEARCH) != (DEQUE_BSEARCH, DEQUE_BSEARCH_END):
        raise x.EvidenceError("VecDeque binary_search FDE moved")
    if image.relative().get(REPORT_SLOT) != REPORT_TARGET:
        raise x.EvidenceError("overflow report slot moved")
    sections = {
        "follower_equity_projection": run_section(
            image, "follower_equity_projection", FOL_EQ, FOL_EQ_END, FOL_EQ_HEADER,
            fol_eq_rows, FOL_EQ_CONTROLS, TESTS / "follower_equity_projection_115.tsv", write,
        ),
    }
    result = {"target_sha256": x.SHA256, "sections": sections}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        RESULT.write_text(text)
    elif RESULT.read_text() != text:
        raise x.EvidenceError("verification.json differs")
    for name, info in sections.items():
        print("%s: %d rows, %d/%d insns, %d controls" % (
            name, info["rows"]["count"], info["executed"], info["instructions"], len(info["controls"])))


if __name__ == "__main__":
    main()
