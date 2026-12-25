"""RE-009 #3910. Interpret archive entry initialization against synthetic sorted keys."""
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path.cwd() / "research/work-items/RE-009-i3910-archive-scan"))
import verify as prior
from verify import H, P, READER, U64, be, x

START, END = 0x51eb190, 0x51eb7e9
ENTRY, ROOT, LEAF = H+0x400, H+0x500, H+0x600
OLD = (2, 42, 56, 3)
FORCE = 0x64f01d8
BASE = 0x10000000
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def placed(base, raw, fields):
    data = bytearray(raw)
    for field in fields:
        offset = field["offset"]
        check(data[offset:offset+4] == bytes(4), "object relocation placeholder")
        struct.pack_into("<i", data, offset, field["destination"] - base - offset - 4)
    return bytes(data)


def check(value, why):
    if not value:
        raise ValueError(why)


class ExitProbe(Exception):
    """A panic boundary reached with its expected arguments."""


class Run(prior.Run):
    def __init__(self, image, changes=None, variant=None):
        super().__init__(image, changes)
        m = self.m
        m.step_limit = 1000000
        m.calls.update({0x5c842e0: self.now, 0x5c84210: self.elapsed})
        m.slots[0x5c87d50] = self.force
        m.slots[0x141e251] = self.no_leaf
        m.slots[0x1680c10] = self.no_cursor
        hooks = set(m.calls) | set(m.slots)

        class Native:
            def __contains__(self, va):
                return va not in hooks

        m.real = Native()
        step = m.step
        self.base, self.end, self.seed_at = START, END, START+0x198
        if variant is not None:
            doc = json.loads((HERE/'records.json').read_bytes())
            name = 'primary' if variant == 'placed' else variant
            raw = (HERE/(name+'.bin')).read_bytes()
            check(doc['target_sha256'] == SHA, "certificate digest")
            if name == "primary":
                fields, expected_sha = doc['fields'], doc['object_sha256']
                linked = placed(START, raw, fields)
                check(linked == (HERE/'placed.bin').read_bytes() and len(linked) == END-START and
                      sha256(linked).hexdigest() == doc['placed_sha256'] == doc['target_body_sha256'],
                      'placement replay')
            else:
                ctl = doc['controls']['variants'][variant]
                fields, expected_sha = ctl['fields'], ctl['raw_sha256']
            check(sha256(raw).hexdigest() == expected_sha, 'independent object')
            if variant == 'placed':
                candidate = (HERE/'placed.bin').read_bytes()
            else:
                candidate = placed(BASE, raw, fields)
                self.base, self.end = BASE, BASE + len(raw)
            check(raw.count(bytes.fromhex('48ffc5')) == 1, 'counter increment')
            self.seed_at = self.base + raw.index(bytes.fromhex('48ffc5'))
            fallback = m.read_code

            def read_code(va, size):
                if self.base <= va < self.end:
                    return candidate[va-self.base:va-self.base+size]
                check(not START <= va < END, 'entry replay fell back to target')
                return fallback(va, size)

            m.read_code = read_code

        def advance(row):
            if row.va == self.seed_at and self.seed is not None:
                # A synthetic register seed makes saturation reachable in a
                # short trace. The increment and conditional move still run.
                m.regs[x.RBP], self.seed = self.seed, None
            return step(row)

        m.step = advance

    def now(self, m):
        self.events.append("clock")
        m.regs[x.RAX], m.regs[x.RDX], m.keep_rdx = 500, 2, True

    def elapsed(self, m):
        self.events.append("elapsed")
        m.memory.put_bytes(m.regs[x.RDI], bytes(24))
        m.regs[x.RAX] = m.regs[x.RDI]

    def force(self, m):
        check(m.regs[x.RDI] == FORCE, "Once state")
        self.events.append("force")
        m.memory.statics[FORCE] = 0

    def malloc(self, m):
        if self.fault == "no_leaf" and m.regs[x.RDI] == 0x170:
            m.regs[x.RAX] = 0
        else:
            super().malloc(m)

    def no_leaf(self, m):
        check((m.regs[x.RDI], m.regs[x.RSI]) == (8, 0x170), "leaf allocation error")
        raise ExitProbe("no_leaf")

    def it_create(self, m):
        super().it_create(m)
        if self.fault == "no_cursor":
            m.regs[x.RAX] = 0

    def no_cursor(self, m):
        check(m.regs[x.RDI] == 0x649e8d0, "unwrap Location")
        raise ExitProbe("no_cursor")

    def valid(self, m):
        super().valid(m)
        self.valid_reads += 1
        if self.fault == "expired" and self.valid_reads == 2:
            m.regs[x.RAX] = 0

    def seek(self, m):
        super().seek(m)
        if self.fault in ("bare", "short"):
            check(self.db[0][0] == (P if self.fault == "bare" else P[:1]), "seek fixture")
            self.pos = 0

    def key(self, m):
        self.fetches += 1
        if self.fault == "null" and self.pos == len(self.db)-1:
            m.regs[x.RAX] = 0
            return
        super().key(m)

    def value(self, m):
        raise ValueError("tracker must not read row values")

    def row(self, keys, mode, state="new", fault=None, seed=None, cached=False):
        self.fresh([(k, ("ok", 0)) for k in keys])
        self.fault, self.seed, self.fetches, self.valid_reads = fault, seed, 0, 0
        self.bump = H+0x90000
        m, mem = self.m, self.m.memory
        mem.statics[FORCE] = 0 if cached else 3
        mem.write(READER+0x20, 1, mode)
        mem.put_bytes(ROOT, bytes(24))
        mem.put_bytes(LEAF, bytes(0x170))
        if state != "new":
            mem.write(ROOT, 8, LEAF)
        if state == "occupied":
            mem.put_bytes(ENTRY, struct.pack("<QQQQQ", 1, LEAF, 0, 0, ROOT))
            mem.write(LEAF+0x16a, 2, 1)
            mem.write(ROOT+16, 8, 1)
            mem.put_bytes(LEAF, struct.pack("<QQQQ", *OLD))
        else:
            ptr = 0 if state == "new" else LEAF
            mem.put_bytes(ENTRY, struct.pack("<QQQQQ", 0, ROOT, ptr, 0, 0))
        out = m.run(self.base, {x.RDI: ENTRY, x.RSI: READER, x.RDX: ROOT+40})
        check(out == mem.read(ROOT, 8) and mem.read(ROOT+8, 8) == 0 and
              mem.read(ROOT+16, 8) == 1 and mem.read(out+0x16a, 2) == 1, "map root")
        check(not self.bad_frees and self.live == ({out: 0x170} if state == "new" else {}),
              "live allocations")
        check(state == "new" or out == LEAF, "existing leaf")
        words = struct.unpack("<QQQQ", mem.bytes_at(out, 32))
        # Ignore padding in the Empty and First variants.
        return words[:(1, 2, 4)[words[0]]], self.fetches, self.events


def expected(keys, mode, state="new", fault=None, seed=None, cached=False):
    if state == "occupied":
        return OLD, 0, []
    events = ["clock", "seek " + (P+be(0)).hex()]
    count, fetches, valid = seed or 0, 0, []
    for key in sorted(keys):
        if fault == "expired":
            break
        if key < P+be(0) and fault not in ("short", "bare"):
            continue
        fetches += 1
        if (fault == "null" and key == max(keys)) or not key.startswith(P):
            break
        if len(key) == len(P)+8:
            valid.append(int.from_bytes(key[len(P):], "big"))
            if mode in (1, 3, 4):
                break
        count = min(U64, count+1)
    if valid and mode in (1, 3, 4):
        value = (1, valid[0])
    else:
        if count > 5000:
            if not cached:
                events.append("force")
            events.extend(("clock", "elapsed"))
        value = (2, valid[0], valid[-1], count) if valid and mode < 21 else (0,)
    return value, fetches, events+["iterator destroy", "read options destroy"]


def main():
    check(__debug__, "prior allocator and RocksDB checks need Python assertions")
    image = x.load_image()
    check(image.fde_ends[START] == END, "entry FDE")
    check(prior.SHA256 == SHA, "prior image identity")
    runner = Run(image)
    rust = Run(image, variant="primary")
    linked = Run(image, variant="placed")
    guard = Run(image, variant="ctl_guard")
    programs = [("target", runner), ("Rust at target VA", linked),
                ("Rust at independent VA", rust), ("former guard", guard)]
    keys = [b"Ea", P, P+be(0x123456789abcdef), P+be(U64), b"Ec"]
    malformed = [P+b"\x80"+bytes(n-1) for n in (1, 2, 7, 9, 10, 16, 64, 255, 1024)]
    groups = [[], [b"Ec"], [P+be(0)], [P+be(U64)], malformed, keys, keys+malformed]
    cases = 0

    def check_case(*args, **kw):
        nonlocal cases
        got = runner.row(*args, **kw)
        want = expected(*args, **kw)
        check(got == want, f"case {cases}: {got} != {want}")
        for label, implementation in programs[1:]:
            rebuilt = implementation.row(*args, **kw)
            check(rebuilt == want, f"{label} case {cases}: {rebuilt} != {want}")
            check(runner.frees == implementation.frees and runner.live == implementation.live and
                  runner.pos == implementation.pos and runner.valid_reads == implementation.valid_reads,
                  "allocation and iterator states")
        cases += 1

    for mode in range(29):
        for fixture in groups:
            for state in ("new", "vacant", "occupied"):
                check_case(fixture, mode, state)
    print("all 29 table kinds, new root, vacant leaf and occupied", cases)
    check_case([P, P+be(2)], 0, fault="bare")
    check_case([P[:1], P+be(2)], 0, fault="short")
    check_case([P+be(2)], 0, fault="expired")
    check_case([P+be(2)], 0, seed=U64)
    check_case([P+be(2)], 0, seed=U64-1)
    for n in (5000, 5001):
        rows = [P+be(v) for v in range(n)]
        check_case(rows, 0)
        check_case(rows+[b"Ec"], 0, fault="null")
        check_case(rows, 23, cached=True)
    check(START+0x280 in runner.m.seen, "empty suffix control")
    print("including empty suffix, counter seeds and slow threshold", cases)
    for fault in ("no_leaf", "no_cursor"):
        for _, implementation in programs:
            try:
                implementation.row(keys, 0, fault=fault)
            except ExitProbe as stop:
                check(stop.args == (fault,), "wrong panic boundary")
                check(implementation.m.memory.bytes_at(ROOT, 24) == bytes(24), "changed root")
                check(not implementation.live and not implementation.bad_frees, "panic allocations")
            else:
                raise ValueError("missed panic")
        print("confirmed panic boundary", fault)
    for name, impl in programs:
        coverage = sum(impl.base <= pc < impl.end for pc in impl.m.seen)
        check(coverage == 309, name + " instruction coverage")
        print(name, "distinct entry instructions", coverage)
    target_seen = {pc-START for pc in runner.m.seen if START <= pc < END}
    rust_seen = {pc-BASE for pc in rust.m.seen if BASE <= pc < rust.end}
    linked_seen = {pc-START for pc in linked.m.seen if START <= pc < END}
    check(target_seen == linked_seen == rust_seen, "different instruction coverage")
    print("matched exercised instruction offsets", len(target_seen))
    for variant, fixture, kw in [
            ("ctl_endian", keys, {}), ("ctl_threshold", rows, {}),
            ("ctl_wrap", keys, {"seed": U64})]:
        wrong = Run(image, variant=variant)
        check(wrong.row(fixture, 0, **kw) != expected(fixture, 0, **kw), variant)
        print("rejected Rust", variant)
    controls = [
        ("width", 0x241, "08", "07", keys+malformed, 0, {}),
        ("byte order", 0x248, "490fce", "909090", keys, 0, {}),
        ("low bit", 0x251, "01", "00", keys, 0, {}),
        ("suffix tag", 0x259, "01", "00", keys, 0, {}),
        ("first kind", 0x2ac, "05", "07", keys, 1, {}),
        ("span kind", 0x3ad, "e5", "e4", keys, 0, {}),
        ("disabled kind", 0x3ec, "e0", "c0", keys, 21, {}),
        ("saturation", 0x1a2, "480f44e8", "90909090", keys, 0, {"seed": U64}),
    ]
    for label, offset, old, new, store, mode, kw in controls:
        site = START+offset
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        check(runner.m.read_code(site, len(old)) == old and len(old) == len(new), "control site")
        mutant = Run(image, {site+i: v for i, v in enumerate(new)})
        check(mutant.row(store, mode, **kw) != expected(store, mode, **kw), label)
        print("rejected", label)


if __name__ == "__main__":
    main()
