"""RE-001 #3914: node #115 sweep selection callback 0x24e5f90 executed on target bytes.

The node binary is never executed. tools/x86_115.py interprets the callback's own instructions from the pinned ELF.
Its callees are hooks that check the arguments the target passes: the valuation dispatcher 0x2c32960 (results are
fixtures; its tags are executed in the dispatch-tags, spot-sum and tag4-vault-equity packets), the 0x4716880
lookup on exchange +0x3c58 and the Vec grow slot 0x64e4d30. The earlier sweep-selection packet derived the keep
predicate from the CFG with abstract helper outcomes; this packet runs the bytes over concrete rows.

    python3 -B research/work-items/RE-001-i3914-l1-shared-sweep-selection-exec/verify.py [--write]

--write regenerates records.json and src/l1-shared/tests/sweep_selection_vectors.tsv.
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
from x86_115 import RAX, RBP, RDI, RDX, RSI, HEAP_BASE, Machine, load_image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x24e5f90, 0x24e61af
LANDING = 0x24e6179                    # [LANDING, END) is reached only by unwinding
CALLER_SITE, CALLER_FDE = 0x29f988e, 0x29f97e0
DISPATCH, LOOKUP = 0x2c32960, 0x4716880
GROW_SLOT, GROW_TARGET = 0x64e4d30, 0x43bc600
DEALLOC_SLOT = 0x64df4a0
M64 = (1 << 64) - 1
VECTORS = ROOT / "src/l1-shared/tests/sweep_selection_vectors.tsv"

FOLDER = HEAP_BASE + 0x100              # (cap, ptr, len, &env)
ENVP = HEAP_BASE + 0x200
CLOSURE = HEAP_BASE + 0x220             # (&counter, exchange)
COUNTER = HEAP_BASE + 0x240
SLICE = HEAP_BASE + 0x300               # (begin, end)
OUT = HEAP_BASE + 0x400
EXCH = HEAP_BASE + 0x10000
ROWS = HEAP_BASE + 0x20000
ARENA = HEAP_BASE + 0x40000
USED = 0x80000
HOOK_GROW = 0xC0DE0100


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------------------------- model (independent)

def model(case):
    """Kept keys (appended to the initial ones) and the call trace."""
    kept, trace = list(case["initial"]), []
    for i, row in enumerate(case["rows"]):
        key = row["key"]
        if int.from_bytes(key[12:20], "little") % 40 != case["counter"]:
            kept.append(key)
            continue
        keep = False
        for tag in range(5):
            trace.append(("v", i, tag))
            if row["values"][tag]:
                keep = True
                break
        if not keep:
            trace.append(("l", i))
            keep = row["listed"]
        if keep:
            kept.append(key)
    return kept, trace


# ---------------------------------------------------------------------------------------------- target facts

def facts(image):
    blob = image.blob
    require(digest(blob) == SHA, "wrong target")
    require(image.exact_fde(START) == (START, END), "FDE extent")
    body = bytes(blob[image.offset(START):image.offset(START) + END - START])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(body, START))
    require(sum(i.size for i in insns) == len(body), "disassembly covers the FDE")
    relative = image.relative()
    require(relative.get(GROW_SLOT) == GROW_TARGET, "grow slot")
    require(not [s for s, v in relative.items() if v == START], "no RELATIVE slot names the callback")
    text_va, text = image.text_bytes()
    sites = []
    at = text.find(b"\xe8")
    while at >= 0:
        if at + 5 <= len(text) and text_va + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == START:
            sites.append(text_va + at)
        at = text.find(b"\xe8", at + 1)
    real = []
    for s in sites:
        try:
            lo, hi = image.fde(s)
        except Exception:
            continue
        code = bytes(blob[image.offset(lo):image.offset(hi)])
        if any(i.address == s and i.mnemonic == "call" for i in md.disasm(code, lo)):
            real.append((s, lo))
    require(real == [(CALLER_SITE, CALLER_FDE)], "the only rel32 caller is 0x29f988e in 0x29f97e0")
    calls = [(hex(i.address), i.op_str) for i in insns if i.mnemonic == "call"]
    return dict(target_sha256=SHA, fde=[hex(START), hex(END)], size=END - START, body_sha256=digest(body),
                instructions=len(insns), unwinding_only=[hex(LANDING), hex(END)],
                rel32_callers=[dict(site=hex(s), fde=hex(lo)) for s, lo in real],
                grow_slot=[hex(GROW_SLOT), hex(GROW_TARGET)], calls=calls), insns


# ---------------------------------------------------------------------------------------------- emulation

class Harness:
    def __init__(self, image, patches=None):
        self.m = m = Machine(image, patches)
        m.calls[DISPATCH] = self.h_dispatch
        m.calls[LOOKUP] = self.h_lookup
        m.memory.statics[GROW_SLOT] = HOOK_GROW
        m.slots[HOOK_GROW] = self.h_grow

    def rd(self, a, n=8):
        return self.m.memory.read(a, n)

    def wr(self, a, v, n=8):
        self.m.memory.write(a, n, v)

    def alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        require(self.arena <= HEAP_BASE + USED, "arena exhausted")
        return at

    def row_of(self, key_ptr):
        key = self.m.memory.bytes_at(key_ptr, 20)
        require(key == self.case["rows"][self.current]["key"], "key copy is the current row's key")
        return self.current

    def h_dispatch(self, m):
        r = m.regs
        self.current = self.cursor()
        require(r[RDI] == EXCH, "dispatcher context is the exchange")
        i = self.row_of(r[RDX])
        tag = r[RSI] & 0xFF
        self.trace.append(("v", i, tag))
        m.regs[RAX] = self.case["rows"][i]["values"][tag] & M64

    def h_lookup(self, m):
        r = m.regs
        self.current = self.cursor()
        require(r[RDI] == EXCH + 0x3c58, "lookup map is exchange +0x3c58")
        i = self.row_of(r[RSI])
        self.trace.append(("l", i))
        m.regs[RAX] = 0x7E570000 if self.case["rows"][i]["listed"] else 0

    def cursor(self):
        # the callback keeps the current row pointer in RBP
        off = self.m.regs[RBP] - ROWS
        require(off % 0x60 == 0, "row pointer on a 0x60 boundary")
        return off // 0x60

    def h_grow(self, m):
        v = m.regs[RDI]
        cap, ptr, length = self.rd(v), self.rd(v + 8), self.rd(v + 16)
        require(length == cap, "grow only when full")
        new_cap = max(2 * cap, cap + 1, 4)
        new = self.alloc(20 * new_cap)
        if cap:
            m.memory.copy(new, ptr, 20 * length)
        self.wr(v, new_cap)
        self.wr(v + 8, new)
        self.grows.append((cap, new_cap))

    def run(self, case):
        m = self.m
        m.memory.reset(USED)
        self.case, self.trace, self.grows, self.arena, self.current = case, [], [], ARENA, None
        init = case["initial"]
        cap = case["initial_cap"]
        buf = self.alloc(20 * cap) if cap else 1
        for k, key in enumerate(init):
            m.memory.put_bytes(buf + 20 * k, key)
        self.wr(FOLDER, cap)
        self.wr(FOLDER + 8, buf)
        self.wr(FOLDER + 16, len(init))
        self.wr(FOLDER + 24, ENVP)
        self.wr(ENVP, CLOSURE)
        self.wr(CLOSURE, COUNTER)
        self.wr(CLOSURE + 8, EXCH)
        self.wr(COUNTER, case["counter"])
        for i, row in enumerate(case["rows"]):
            at = ROWS + 0x60 * i
            m.memory.put_bytes(at, bytes(row["filler"]))
            m.memory.put_bytes(at + 0x48, row["key"])
        self.wr(SLICE, ROWS)
        self.wr(SLICE + 8, ROWS + 0x60 * len(case["rows"]))
        ret = m.run(START, {RDI: OUT, RSI: FOLDER, RDX: SLICE})
        require(ret == OUT, "returns the out pointer")
        cap, ptr, length, env = (self.rd(OUT + 8 * k) for k in range(4))
        keys = [m.memory.bytes_at(ptr + 20 * k, 20) for k in range(length)]
        return dict(cap=cap, length=length, env=env, keys=keys, trace=self.trace, grows=self.grows)


# ---------------------------------------------------------------------------------------------- vectors

def key_with_bucket(rng, bucket):
    head = bytes(rng.randrange(256) for _ in range(12))
    tail = rng.randrange(1 << 64)
    tail = tail - tail % 40 + bucket
    if tail > M64:
        tail -= 40
    return head + tail.to_bytes(8, "little")


def gen(rng):
    edge_tails = [0, 39, 40, 41, M64, M64 - 15, 1 << 63, (1 << 63) - 1, 40 * 12345 + 7]
    values = [0, 0, 0, 0, 1, M64, 1 << 63, 12345]
    cases = []

    def row(rng, counter, p_match=0.6):
        if counter < 40 and rng.random() < p_match:
            key = key_with_bucket(rng, counter)
        elif rng.random() < 0.15:
            key = bytes(rng.randrange(256) for _ in range(12)) + rng.choice(edge_tails).to_bytes(8, "little")
        else:
            key = bytes(rng.randrange(256) for _ in range(20))
        depth = rng.randrange(0, 7)        # first nonzero tag, 5 = none
        vals = [0] * 5
        if depth < 5:
            vals[depth] = rng.choice(values[4:])
        for t in range(depth + 1, 5):
            vals[t] = rng.choice(values)    # never asked once an earlier tag is nonzero
        return dict(key=key, values=vals, listed=rng.random() < 0.5,
                    filler=[rng.randrange(256) for _ in range(0x48)] + [0] * 0x18)

    # exhaustive short-circuit table for one matching row: first nonzero tag 0..4 or none, listed or not
    for depth in range(6):
        for listed in (False, True):
            for counter in (0, 17, 39):
                r = row(rng, counter, 1.0)
                r["values"] = [0] * 5
                if depth < 5:
                    r["values"][depth] = 1
                r["listed"] = listed
                cases.append(dict(counter=counter, rows=[r], initial=[], initial_cap=0))
    # every bucket value of a counter, edge tails, out-of-domain counters
    for counter in list(range(40)) + [40, 41, 1 << 63, M64]:
        n = rng.randrange(0, 9)
        cases.append(dict(counter=counter, rows=[row(rng, counter) for _ in range(n)], initial=[], initial_cap=0))
    for t in edge_tails:
        for counter in (t % 40, (t + 1) % 40):
            r = row(rng, counter)
            r["key"] = r["key"][:12] + t.to_bytes(8, "little")
            cases.append(dict(counter=counter, rows=[r], initial=[], initial_cap=0))
    # random batches, with a non-empty folder (full, slack, empty) before the call
    for _ in range(400):
        counter = rng.choice(list(range(40)) * 4 + [40, M64])
        n = rng.randrange(0, 13)
        k0 = rng.choice([0, 0, 1, 3, 4, 5])
        cap = k0 + rng.choice([0, 0, 1, 3])
        initial = [bytes(rng.randrange(256) for _ in range(20)) for _ in range(k0)]
        cases.append(dict(counter=counter, rows=[row(rng, counter) for _ in range(n)], initial=initial,
                          initial_cap=cap))
    return cases


def check(cases, results):
    for c, got in zip(cases, results):
        want_keys, want_trace = model(c)
        require(got["keys"] == want_keys, "kept keys")
        require(got["trace"] == want_trace, "call order and short circuit")
        require(got["env"] == ENVP, "folder closure word passed through")
        cap = c["initial_cap"]
        for old, new in got["grows"]:
            require(old == cap, "grow from the current capacity")
            cap = new
        require(got["cap"] == cap and got["length"] == len(want_keys), "returned Vec header")


def tsv(cases, results):
    lines = ["# counter\tinitial_keys\trows (key_hex:v0,v1,v2,v3,v4:listed)\tkept_keys\tcall_trace\n"]
    for c, got in zip(cases, results):
        rows = ";".join("%s:%s:%d" % (r["key"].hex(), ",".join("%d" % v for v in r["values"]), r["listed"])
                        for r in c["rows"]) or "-"
        init = ",".join(k.hex() for k in c["initial"]) or "-"
        kept = ",".join(k.hex() for k in got["keys"]) or "-"
        trace = ",".join(("v%d.%d" % (e[1], e[2])) if e[0] == "v" else ("l%d" % e[1]) for e in got["trace"]) or "-"
        lines.append("%d\t%s\t%s\t%s\t%s\n" % (c["counter"], init, rows, kept, trace))
    return "".join(lines).encode()


MUTANTS = [  # (label, va, original hex, replacement hex)
    ("key tail +0x54 -> +0x50 at 0x24e5fdc", 0x24e5fdf, "54", "50"),
    ("reciprocal low byte 0xcd -> 0xcf at 0x24e5fe3", 0x24e5fe5, "cd", "cf"),
    ("bucket jne -> je at 0x24e6005", 0x24e6006, "85", "84"),
    ("tag-0 jne -> je at 0x24e6036", 0x24e6037, "85", "84"),
    ("second tag 1 -> 2 at 0x24e603f", 0x24e6040, "01", "02"),
    ("lookup map +0x3c58 -> +0x3c60 at 0x24e6090", 0x24e6093, "58", "60"),
    ("lookup je -> jne at 0x24e60b5", 0x24e60b6, "84", "85"),
]


def outcome(h, c):
    try:
        g = h.run(c)
        return (tuple(g["keys"]), tuple(g["trace"]), g["cap"])
    except (Exception, SystemExit) as e:  # a hook refusing the arguments counts as a change
        return ("halt", str(e)[:60])


EXPECTED_OFFLINE_LOG_EXACT = ['target 0x24e5f90 0x24e61af 17758cb49747523312890db7ddb3792459272c8e0ab87a43cc6322434ba0369a instructions 144', "rel32 caller [{'site': '0x29f988e', 'fde': '0x29f97e0'}]", 'vectors 498 rows 2568 matching_rows 1557 kept 2383 dispatcher_calls 5571 lookups 414 grows 663 model agreement all', 'executed 128 of 128 non-unwinding instructions; missed []', 'mutants caught 7 of 7', '  key tail +0x54 -> +0x50 at 0x24e5fdc             411', '  reciprocal low byte 0xcd -> 0xcf at 0x24e5fe3    27', '  bucket jne -> je at 0x24e6005                    455', '  tag-0 jne -> je at 0x24e6036                     413', '  second tag 1 -> 2 at 0x24e603f                   396', '  lookup map +0x3c58 -> +0x3c60 at 0x24e6090       249', '  lookup je -> jne at 0x24e60b5                    249', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', 'rust_mutants.sh: caught 7 of 7']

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
    cases = gen(random.Random(3914_2))
    h = Harness(image)
    results = [h.run(c) for c in cases]
    check(cases, results)
    reachable = [i.address for i in insns if i.address < LANDING]
    missed = [hex(a) for a in reachable if a not in h.m.seen]
    stats = dict(rows=sum(len(c["rows"]) for c in cases),
                 matching_rows=sum(1 for c in cases for r in c["rows"]
                                   if int.from_bytes(r["key"][12:], "little") % 40 == c["counter"]),
                 kept=sum(len(g["keys"]) - len(c["initial"]) for c, g in zip(cases, results)),
                 dispatcher_calls=sum(1 for g in results for e in g["trace"] if e[0] == "v"),
                 lookups=sum(1 for g in results for e in g["trace"] if e[0] == "l"),
                 grows=sum(len(g["grows"]) for g in results))
    base = [outcome(h, c) for c in cases]
    caught = []
    for label, va, old, new in MUTANTS:
        off = image.offset(va)
        require(bytes(image.blob[off:off + len(old) // 2]).hex() == old, "mutant base bytes: " + label)
        hm = Harness(image, patches={va + k: b for k, b in enumerate(bytes.fromhex(new))})
        changed = sum(outcome(hm, c) != want for c, want in zip(cases, base))
        require(changed > 0, "mutant survived: " + label)
        caught.append(dict(mutant=label, changed_vectors=changed))
    data = tsv(cases, results)
    record.update(vectors=dict(count=len(cases), **stats, file=VECTORS.relative_to(ROOT).as_posix(),
                               file_sha256=digest(data)),
                  executed=dict(reachable_without_unwinding=len(reachable), executed=len(reachable) - len(missed),
                                not_executed=missed),
                  mutation_controls=caught)
    out = (json.dumps(record, indent=1) + "\n").encode()
    for path, blob in ((HERE / "records.json", out), (VECTORS, data)):
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "drift in %s" % path.relative_to(ROOT))
    print("target", hex(START), hex(END), record["body_sha256"], "instructions", record["instructions"])
    print("rel32 caller", record["rel32_callers"])
    print("vectors", len(cases), " ".join("%s %d" % kv for kv in stats.items()), "model agreement all")
    print("executed", len(reachable) - len(missed), "of", len(reachable), "non-unwinding instructions; missed", missed)
    print("mutants caught", len(caught), "of", len(MUTANTS))
    for c in caught:
        print("  %-48s %d" % (c["mutant"], c["changed_vectors"]))


if __name__ == "__main__":
    main()
