"""Interpret the separately linked Rust scan and #115 with identical helper hooks."""
from collections import Counter
from hashlib import sha256
import json
import struct
import sys

from census import HERE, PACKETS, START, TARGET_LEN, OBJ_LEN, placement, read, require, sha

sys.path.insert(0, str(PACKETS / "RE-009-i3910-archive-scan"))
import verify as baseline
from verify import P, ROW, PAIR, STORE, U64, be, x

# A synthetic address space for the independent ET_REL function. Its external
# calls refer to the existing interpreter's helper addresses and FFI hooks.
BASE = 0x10000000


def payload(n):
    return struct.pack("<QQ", n & 1, n) + bytes((i + 73*n) % 251 for i in range(16, ROW))


class Run(baseline.Run):
    def __init__(self, image, candidate=None, fault=False):
        super().__init__(image)
        self.fault = fault
        self.lengths = Counter()
        if candidate is not None:
            machine = self.m
            read_code, dispatch = machine.read_code, machine.run

            def linked(va, size):
                if BASE <= va < BASE + len(candidate):
                    return candidate[va-BASE:va-BASE+size]
                require(not START <= va < START + TARGET_LEN, "unexpected return to native scan")
                return read_code(va, size)

            def launch(va, args):
                require(va == START, "unexpected entry")
                return dispatch(BASE, args)

            machine.read_code = linked
            machine.run = launch

    def fresh(self, store):
        self.calls, self.pairs = [], []
        super().fresh(store)

    def seek(self, m):
        super().seek(m)
        if self.fault:
            # Deliberate violation of sorted Seek's lower bound. Normal Seek
            # cannot point to the bare prefix preceding prefix || be64(0).
            require(self.db[0][0] == P, "fault fixture")
            self.pos = 0

    def key(self, m):
        self.calls.append(("key", self.db[self.pos][0]))
        super().key(m)

    def value(self, m):
        key = self.db[self.pos][0]
        self.calls.append(("value", key))
        self.lengths[len(key)-len(P)] += 1
        super().value(m)

    def decode(self, m):
        key, raw, _, _ = self.db[self.pos]
        self.calls.append(("decode", key))
        super().decode(m)
        if raw[:2] == b"OK":
            m.memory.put_bytes(m.regs[x.RDI], payload(int.from_bytes(raw[2:], "big")))

    def memcpy(self, m):
        dst, count = m.regs[x.RDI], m.regs[x.RDX]
        super().memcpy(m)
        if count == PAIR:
            # Inspect all bytes before the in-place projection drops the key.
            self.pairs.append(m.memory.bytes_at(dst, PAIR))

    def observation(self, store, query):
        rows, _ = self.scan(store, *query)
        ptr = self.m.memory.read(baseline.OUT+8, 8)
        projected = self.m.memory.bytes_at(ptr, ROW*len(rows)) if rows else b""
        return (rows, tuple(self.pairs), projected, tuple(self.calls), tuple(self.events),
                tuple(self.errors), tuple(self.anyhow), tuple(self.frees), self.live.copy())


def checked_observation(store, q, a, b):
    observed = a.observation(store, q)
    other = b.observation(store, q)
    require(observed == other, f"trace differs for {q}")
    rows, pairs, projected, calls = observed[:4]
    values = baseline.reference(store, *q)
    require(rows == values, f"projected ids {q}")
    ok = dict(store)
    expected = []
    for op, key in calls:
        if op != "decode":
            continue
        require(len(key) == len(P)+8 and key.startswith(P), "decoded malformed suffix")
        kind, value = ok[key]
        if kind == "ok":
            expected.append(key[len(P):][::-1] + payload(value))
    require(pairs == tuple(expected), "height, row header or row tail mismatch")
    require(projected == b"".join(payload(n) for n in rows), "raw row bytes")
    return rows, len(pairs), len(a.errors)


def fixture():
    # Span the growth and projection capacity changes. Give the cursor
    # malformed suffixes on both sides of eight bytes within the key range.
    store = [(P, ("ok", 777))]
    for width in [*range(1, 33), 48, 64, 255, 256, 1024]:
        if width != 8:
            store.append((P + b"\x20" + bytes(width-1), ("ok", 256+width)))
    for i in range(140):
        height = 0x0123456789abcdef + i * 0x101010101010101
        store.append((P + be(height), ("ok", 2*i+1)))
    store += [(P + be(0), ("ok", 8)), (P + be(U64), ("ok", 9))]
    return sorted(store)


def changed(code, offset, old, new):
    require(len(old) == len(new) and code[offset:offset+len(old)] == old, "mutation site")
    return code[:offset] + new + code[offset+len(old):]


def mutants(image, candidate):
    test = [(P, ("ok", 80)), (P + bytes(7), ("ok", 70)),
            (P + be(0x0123456789abcdef), ("ok", 42))]
    q = (0, U64, False, None)
    gold = Run(image, fault=True).observation(test, q)
    require(gold[0] == [42], "control fixture")
    # Rebase just the four-byte fields of the compiler output. Apply target
    # mutation controls to the interpreter image through the existing API.
    for site, off, old, new, ids_differ in [
        ("empty tag", 0x325, b"\x01", b"\x00", True),
        ("present tag", 0x310, b"\x01", b"\x00", True),
        ("byte order", 0x305, b"\x49\x0f\xcf", b"\x90"*3, False),
        ("short tail", 0x38d, b"\xd8", b"\xd7", False),
        ("key width", 0x2fa, b"\x08", b"\x07", True),
    ]:
        for obj in (True, False):
            label = ("compiler " if obj else "target ") + site
            if obj:
                run = Run(image, changed(candidate, off, old, new), fault=True)
            else:
                require(read(START+off, len(old)) == old, "target mutation site")
                run = Run(image, fault=True)
                run.m.patches = {START+off+i: v for i, v in enumerate(new)}
            observed = run.observation(test, q)
            require(observed[1] != gold[1] and (observed[0] != gold[0]) == ids_differ, label)
            print("rejected", label, "projected ids changed", ids_differ)


def main():
    require(__debug__, "the prior interpreter fixture requires Python assertions")
    result = json.loads((HERE/"comparison.json").read_text(encoding="utf-8"))
    raw = bytes.fromhex((HERE/"rebuilt.hex").read_text(encoding="utf-8"))
    require(sha(raw) == result["source_sha256"] and len(raw) == OBJ_LEN, "compiler body")
    candidate = placement(raw, result["relocations"], BASE)
    image = x.load_image()
    baseline.check_facts(image)
    a, b = Run(image), Run(image, candidate)
    lines = []
    count = failures = 0
    for q in baseline.queries():
        rows, size, errors = checked_observation(STORE, q, a, b)
        lines.append(baseline.query_text(*q) + "\t" + baseline.fmt(rows))
        count += size
        failures += errors
    reference = (baseline.PACKET / "rust-scan.tsv").read_bytes()
    require(lines == [line for line in reference.decode().splitlines() if not line.startswith("#")],
            "prior RocksDB output")
    print("synthetic base", hex(BASE), "placed sha256", sha256(candidate).hexdigest())
    print("original", len(lines), "full query traces", count, "pairs", failures, "errors")
    print("native TSV", sha(reference))
    extra = fixture()
    cases = [(0, U64, rev, n) for rev in (False, True)
             for n in (None, 1, 4, 5, 8, 9, 64, 123, 124, 125, 127, 128, 129, 141, 142, 143)]
    extra_pairs = sum(checked_observation(extra, q, a, b)[1] for q in cases)
    require(0 not in a.lengths and a.lengths == b.lengths, "sorted cursor bounds")
    print("additional", len(cases), "traces", extra_pairs, "pairs, suffix widths", sorted(a.lengths))
    require(START+0x320 not in a.m.seen, "bare prefix unreachable with ordinary seek")
    c, d = Run(image, fault=True), Run(image, candidate, fault=True)
    checked_observation(extra, (0, U64, False, None), c, d)
    require(c.lengths[0] == d.lengths[0] == 1 and START+0x320 in c.m.seen, "empty suffix")
    require(("decode", P) not in c.calls and ("value", P) in c.calls, "empty skipped")
    print("faulty forward Seek, bare prefix reached 0x2698320, no decode")
    print("distinct scan instructions, target", sum(START <= i < START+TARGET_LEN
          for i in a.m.seen | c.m.seen), "compiler", sum(BASE <= i < BASE+OBJ_LEN
          for i in b.m.seen | d.m.seen))
    mutants(image, candidate)


if __name__ == "__main__":
    main()
