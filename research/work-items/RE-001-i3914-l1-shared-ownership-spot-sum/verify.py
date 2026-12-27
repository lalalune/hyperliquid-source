"""RE-001 #3914: node #115 0x3bf4cb0, the tag-1 valuation helper of the sweep dispatcher, executed on target bytes.

The node binary is never executed. tools/x86_115.py interprets the helper's own instructions from the pinned ELF,
including its ring-buffer walk; the map lookup, the B-tree iterator step, the two pricing slots, the diagnostic
and the panic are hooks that check the arguments the target passes.

    python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum/verify.py [--write]

--write regenerates records.json and src/l1-shared/tests/spot_total_vectors.tsv.
"""
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402
from x86_115 import R8, RAX, RCX, RDI, RDX, RSI, HEAP_BASE, Machine, Panicked, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3bf4cb0, 0x3bf4f9f
SLOT_SELF = 0x64e7b60
SLOTS = {"rate": (0x64e78d0, 0x3bf61d0), "scale": (0x64e71b8, 0x434f790), "diag": (0x64e4ea8, 0x4524e40),
         "none": (0x64df830, 0x1680c10), "once": (0x64df9f0, 0x5c87d50)}
LOOKUP, BTREE_NEXT = 0x4716cc0, 0x37c4880
DEFAULT, ONCE_STATE = 0x64fd958, 0x64fd9a8
LOC = {0x64765d0: "l1/src/qtys/mod.rs:833:1", 0x64768d8: "l1/src/spot_meta.rs:119:33",
       0x6476b48: "library/std/src/sync/once.rs:219:20"}
CAP16 = 10 ** 16
HYPE = 0x45505948
UMAX = (1 << 64) - 1
VECTORS = ROOT / "src/l1-shared/tests/spot_total_vectors.tsv"

S = HEAP_BASE + 0x1000          # spot context (dispatcher context + 0x80)
R = HEAP_BASE + 0x5000          # third pricing argument (dispatcher context + 0x3ad8), only passed on
KEY = HEAP_BASE + 0x100
VAL = HEAP_BASE + 0x200         # looked-up collection header
RING = HEAP_BASE + 0x8000       # 32-byte elements
NODES = HEAP_BASE + 0x10000     # B-tree entries handed out by the iterator hook
ROWS = HEAP_BASE + 0x20000      # metadata rows, stride 0x158
NAMES = HEAP_BASE + 0x400
USED = 0x30000
HOOKBASE = 0xC0DE0000
NICHE = 1 << 63


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------------------------- model

class Panic(Exception):
    pass


def model(entries, length, hype):
    """entries: (token, amount, rate, flag, scaled) in iteration order."""
    total, diags = 0, 0
    for token, amount, rate, flag, scaled in entries:
        if token == 0:
            part = amount // 100
        elif rate == 0:
            part = 0
        else:
            part = scaled if flag & 1 else 0
            if token != 1:
                if token >= length:
                    raise Panic()
                if token not in hype:
                    part = min(part, CAP16)
        total += part
        if total > UMAX:
            diags += 1
            total = UMAX
    return total, diags


# ---------------------------------------------------------------------------------------------- facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    require(image.exact_fde(START) == (START, END), "FDE extent")
    body = bytes(blob[image.offset(START):image.offset(START) + END - START])
    insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, START))
    require(sum(i.size for i in insns) == len(body), "disassembly covers the FDE")
    relative = image.relative()
    require([s for s, v in relative.items() if v == START] == [SLOT_SELF], "one RELATIVE slot")
    for name, (slot, target) in SLOTS.items():
        require(relative.get(slot) == target, "slot " + name)
    locations = {hex(a): "%s:%d:%d" % image.location(a, relative) for a in LOC}
    require(list(locations.values()) == list(LOC.values()), "Locations")
    text_va, text = image.text_bytes()
    sites = []
    at = text.find(b"\xff\x15")
    while at >= 0:
        if text_va + at + 6 + struct.unpack_from("<i", text, at + 2)[0] == SLOT_SELF:
            sites.append(text_va + at)
        at = text.find(b"\xff\x15", at + 1)
    return dict(target_sha256=SHA, fde=[hex(START), hex(END)], size=END - START, body_sha256=digest(body),
                instructions=len(insns), slot=hex(SLOT_SELF),
                slot_call_sites=[dict(site=hex(s), fde=hex(image.fde(s)[0])) for s in sites],
                slots={k: [hex(a), hex(b)] for k, (a, b) in SLOTS.items()},
                direct_calls=dict(lookup=hex(LOOKUP), btree_next=hex(BTREE_NEXT)),
                statics=dict(default_value=hex(DEFAULT), once_state=hex(ONCE_STATE)), locations=locations), insns


# ---------------------------------------------------------------------------------------------- emulation

class Harness:
    def __init__(self, image, patches=None):
        self.m = m = Machine(image, patches)
        for i, (name, (slot, _)) in enumerate(SLOTS.items()):
            m.memory.statics[slot] = HOOKBASE + 0x100 * i
            m.slots[HOOKBASE + 0x100 * i] = getattr(self, "h_" + name)
        m.calls[LOOKUP] = self.h_lookup
        m.calls[BTREE_NEXT] = self.h_next

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def h_lookup(self, m):
        require(m.regs[RDI] == S + 0x370, "lookup map")
        require(m.memory.bytes_at(m.regs[RSI], 20) == self.c["key"], "key")
        m.regs[RAX] = VAL if self.c["hit"] else 0

    def h_once(self, m):
        r = m.regs
        require((r[RDI], r[RSI] & 0xFF, r[RCX], r[R8]) == (ONCE_STATE, 1, 0x6476b20, 0x6476b48), "Once::call args")
        require(self.rd(self.rd(r[RDX])) == DEFAULT, "Once closure")
        self.events.append("once")

    def h_next(self, m):
        it = m.regs[RDI]
        if self.step == 0:
            require([self.rd(it + 8 * k) for k in range(9)] == self.c["iter"], "B-tree iterator state")
        if self.step < len(self.c["entries"]):
            m.regs[RAX] = NODES + 16 * self.step
            m.regs[RDX] = NODES + 16 * self.step + 8
            m.keep_rdx = True
        else:
            m.regs[RAX] = 0
        self.step += 1

    def entry(self, token):
        priced = [e for e in self.c["entries"] if e[0] != 0]
        require(self.seen_rate < len(priced), "no more priced entries")
        e = priced[self.seen_rate]
        require(e[0] == token, "entries priced in iteration order")
        return e

    def h_rate(self, m):
        r = m.regs
        require((r[RDI], r[RDX]) == (S, R), "rate arguments")
        e = self.entry(r[RSI])
        self.last = e
        self.seen_rate += 1
        m.regs[RAX] = e[2]

    def h_scale(self, m):
        r, e = m.regs, self.last
        require((r[RDI], r[RSI], r[RDX], r[RCX], r[R8]) == (e[1], e[0], e[2], 0, S + 0x10), "scale arguments")
        m.regs[RAX] = e[3]
        m.regs[RDX] = e[4]
        m.keep_rdx = True

    def h_diag(self, m):
        require(m.regs[RDI] & 0xFFFFFFFF == 0 and m.regs[RSI] == 0x64765d0, "diagnostic arguments")
        self.events.append("diag")

    def h_none(self, m):
        require(m.regs[RDI] == 0x64768d8, "row Location")
        raise Panicked("row")

    def run(self, c):
        m = self.m
        m.memory.reset(USED)
        self.c, self.events, self.step, self.seen_rate = c, [], 0, 0
        m.memory.put_bytes(KEY, c["key"])
        m.memory.statics[ONCE_STATE] = c["once"]
        head = VAL if c["hit"] else DEFAULT
        for k, w in enumerate(c["header"]):
            if c["hit"]:
                self.wr(VAL + 8 * k, w)
            else:
                m.memory.statics[DEFAULT + 8 * k] = w
        require(head in (VAL, DEFAULT), "header")
        for slot, (token, amount) in c["ring"].items():
            self.wr(RING + 32 * slot, token)
            self.wr(RING + 32 * slot + 8, amount)
        for k, e in enumerate(c["entries"]):
            if c["header"][0] == NICHE:
                self.wr(NODES + 16 * k, e[0])
                self.wr(NODES + 16 * k + 8, e[1])
        self.wr(S + 0x30, ROWS)
        self.wr(S + 0x38, c["length"])
        for t in range(min(c["length"], 12)):
            self.wr(ROWS + t * 0x158 + 0x40, c["kinds"][t])
            self.wr(ROWS + t * 0x158 + 0x38, NAMES + 4 * t)
            self.wr(NAMES + 4 * t, c["names"][t], 4)
        try:
            out = ("ok", m.run(START, {RDI: S, RSI: KEY, RDX: R}))
        except Panicked:
            out = ("panic", "row")
        if out[0] == "ok":
            require(self.seen_rate == sum(1 for e in c["entries"] if e[0] != 0), "one price per nonzero token")
        return out, self.events.count("diag"), self.events.count("once")


# ---------------------------------------------------------------------------------------------- vectors

def gen(rng):
    cases = []
    amounts = [0, 1, 99, 100, 101, 12345, CAP16 - 1, CAP16, CAP16 + 1, UMAX, 1 << 63]
    for n in range(900):
        length = rng.randrange(0, 12)
        kinds = [rng.choice([4, 4, 3, 5]) for _ in range(12)]
        names = [rng.choice([HYPE, HYPE, HYPE ^ 1, 0x44505948]) for _ in range(12)]
        hype = {t for t in range(min(length, 12)) if kinds[t] == 4 and names[t] == HYPE}
        k = rng.choice([0, 1, 2, 3, 4, 6, 9])
        entries = []
        for _ in range(k):
            token = rng.choice([0, 0, 1, 1, 2, 3, 5, 7, 11, rng.randrange(0, 14)])
            entries.append((token, rng.choice(amounts + [rng.randrange(1 << 64)]),
                            rng.choice([0, 0, 1, rng.randrange(1, 1 << 64)]), rng.choice([0, 1, 1, 2, 3]),
                            rng.choice(amounts + [rng.randrange(1 << 64), rng.randrange(1 << 50)])))
        kind = rng.choice(["ring", "ring", "btree"])
        ring = {}
        if kind == "btree":
            root = 0 if not entries and rng.random() < 0.5 else HEAP_BASE + 0x18000
            height, count = rng.randrange(0, 4), len(entries)
            header = [NICHE, root, height, count]
            flag = 1 if root else 0
            it = [flag, 0, root, height, flag, 0, root, height, count if root else 0]
            if not root:
                entries = []
        else:
            cap = rng.randrange(max(len(entries), 1), len(entries) + 6)
            head = rng.randrange(0, 2 * cap) if cap else 0
            phys = head - (cap if head >= cap else 0)
            for i, e in enumerate(entries):
                ring[(phys + i) % cap] = (e[0], e[1])
            header = [cap, RING, head, len(entries)]
            it = None
        hit = rng.random() < 0.85
        cases.append(dict(key=bytes(rng.randrange(256) for _ in range(20)), hit=hit, once=0 if rng.random() < 0.9 else 1,
                          header=header, ring=ring, entries=entries, iter=it, length=length, kinds=kinds,
                          names=names, hype=hype))
    # saturation: many large rows
    for count in (2, 3, 5):
        entries = [(1, 0, 1, 1, UMAX // 2 + 7)] * count
        ring = {i: (1, 0) for i in range(count)}
        cases.append(dict(key=bytes(20), hit=True, once=0, header=[count, RING, 0, count], ring=ring,
                          entries=entries, iter=None, length=2, kinds=[3] * 12, names=[0] * 12, hype=set()))
    return cases


def expect(c):
    try:
        return ("ok", model(c["entries"], c["length"], c["hype"]))
    except Panic:
        return ("panic", None)


MUTANTS = [
    ("token==1 test -> token==2 (0x3bf4e69)", 0x3bf4e69, "01", "02"),
    ("bounds jae -> jb (0x3bf4e71)", 0x3bf4e71, "0f83", "0f82"),
    ("row kind 4 -> 5 (0x3bf4e87)", 0x3bf4e87, "04", "05"),
    ("cap jb -> jae (0x3bf4ea7)", 0x3bf4ea7, "72", "73"),
    ("token 0 branch je -> jne (0x3bf4e2c)", 0x3bf4e2c, "0f84", "0f85"),
    ("zero rate je -> jne (0x3bf4e41)", 0x3bf4e41, "0f84", "0f85"),
    ("scale flag jne -> je (0x3bf4e61)", 0x3bf4e61, "75", "74"),
    ("ring element stride 0x20 -> 0x28 (0x3bf4df8)", 0x3bf4df8, "20", "28"),
    ("carry jb -> jae (0x3bf4ee1)", 0x3bf4ee1, "72", "73"),
    ("ring wrap ja -> jbe (0x3bf4d3e)", 0x3bf4d3e, "77", "76"),
]


def run_all(h, cases):
    out = []
    for c in cases:
        try:
            out.append(h.run(c))
        except (Exception, SystemExit) as e:  # a hook refusing the arguments counts as a change
            out.append((("halt", str(e)[:50]), None, None))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['target 0x3bf4cb0 0x3bf4f9f 1454c3f6ba2656698193ed17c1294914d719ec225572952d1d050e1a264e2779 instructions 198', 'slot 0x64e7b60 call sites 0x2c32dee(0x2c32960) 0x2c76e8a(0x2c767d0) 0x5575b0e(0x5575680) 0x55763ee(0x5575f60) 0x560e4b8(0x560dd90) 0x560f238(0x560eb10)', 'vectors 903 model agreement all', '  btree default ok         29', '  btree default panic      14', '  btree hit ok             174', '  btree hit panic          87', '  ring default ok          53', '  ring default panic       29', '  ring hit ok              325', '  ring hit panic           192', 'wrapped rings 200 diagnostics 25', "executed 192 of 198 instructions; not executed ['0x3bf4e07', '0x3bf4e0c', '0x3bf4ebd', '0x3bf4efa', '0x3bf4f26', '0x3bf4f29']", 'mutants caught 10 of 10', '  token==1 test -> token==2 (0x3bf4e69)            54', '  bounds jae -> jb (0x3bf4e71)                     414', '  row kind 4 -> 5 (0x3bf4e87)                      16', '  cap jb -> jae (0x3bf4ea7)                        135', '  token 0 branch je -> jne (0x3bf4e2c)             769', '  zero rate je -> jne (0x3bf4e41)                  490', '  scale flag jne -> je (0x3bf4e61)                 247', '  ring element stride 0x20 -> 0x28 (0x3bf4df8)     429', '  carry jb -> jae (0x3bf4ee1)                      12', '  ring wrap ja -> jbe (0x3bf4d3e)                  252']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    write = "--write" in sys.argv
    image = load_image()
    record, insns = facts(image)
    cases = gen(random.Random(39140))
    h = Harness(image)
    results = []
    for c in cases:
        got, diags, onces = h.run(c)
        want = expect(c)
        require(got[0] == want[0], "outcome kind %r vs %r" % (got, want))
        if got[0] == "ok":
            require((got[1], diags) == want[1], "value %r vs %r" % ((got[1], diags), want[1]))
        require(onces == (1 if c["once"] else 0), "Once called iff state nonzero")
        results.append((got, diags))
    missed = [hex(i.address) for i in insns if i.address not in h.m.seen]
    base = [r[0] for r in results]
    caught = []
    for label, va, old, new in MUTANTS:
        off = image.offset(va)
        require(bytes(image.blob[off:off + len(old) // 2]).hex() == old, "mutant base bytes " + label)
        hm = Harness(image, {va + k: b for k, b in enumerate(bytes.fromhex(new))})
        changed = sum(r[0] != b for r, b in zip(run_all(hm, cases), base))
        require(changed > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=changed))
    lines = []
    for c, (got, diags) in zip(cases, results):
        ent = ",".join("%d:%d:%d:%d:%d" % e for e in c["entries"])
        res = "%d\t%d" % (got[1], diags) if got[0] == "ok" else "panic:row\t-"
        lines.append("%d\t%s\t%s\t%s\n" % (c["length"], ",".join(str(t) for t in sorted(c["hype"])), ent, res))
    data = "".join(lines).encode()
    kinds = {}
    for c, (got, _) in zip(cases, results):
        key = ("btree" if c["header"][0] == NICHE else "ring") + (" hit" if c["hit"] else " default") + " " + got[0]
        kinds[key] = kinds.get(key, 0) + 1
    record.update(vectors=dict(count=len(cases), outcomes=dict(sorted(kinds.items())),
                               diagnostics=sum(d for _, d in results if d),
                               wrapped_rings=sum(1 for c in cases if c["header"][0] != NICHE and c["entries"]
                                                 and (c["header"][2] % max(c["header"][0], 1)) + len(c["entries"]) > c["header"][0]),
                               file=VECTORS.relative_to(ROOT).as_posix(), file_sha256=digest(data)),
                  executed=dict(instructions=len(insns), not_executed=missed), mutation_controls=caught)
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, blob in ((HERE / "records.json", out), (VECTORS, data)):
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "drift in %s" % path.relative_to(ROOT))
    print("target", hex(START), hex(END), record["body_sha256"], "instructions", len(insns))
    print("slot", hex(SLOT_SELF), "call sites", " ".join("%s(%s)" % (s["site"], s["fde"]) for s in record["slot_call_sites"]))
    print("vectors", len(cases), "model agreement all")
    for k, v in sorted(kinds.items()):
        print("  %-24s %d" % (k, v))
    print("wrapped rings", record["vectors"]["wrapped_rings"], "diagnostics", record["vectors"]["diagnostics"])
    print("executed", len(insns) - len(missed), "of", len(insns), "instructions; not executed", missed)
    print("mutants caught", len(caught), "of", len(caught))
    for c in caught:
        print("  %-48s %d" % (c["mutant"], c["changed_vectors"]))


if __name__ == "__main__":
    main()
