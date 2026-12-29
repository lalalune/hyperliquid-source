#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 answers for a tokenAnnotation request, from the token to the body.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. Four parts:

1. The request closure 0x2a40320 (FDE 0x2a40320..0x2a40cc0, it holds the whole query) runs from
   #115 bytes on a modelled state: the read lock at state +0x6a8, Instant::now 0x5c842e0 and the
   duration helper 0x5c84210 (clock_gettime, GOT 0x64e1248, served with a fixed time), the
   exchange pointer at state +0xb00, the token rows (0x158 bytes at exchange +0xb0, count +0xb8,
   annotation Option at row +0x80), the token class 0x3c07600 (GOT 0x64e4ec8) on exchange +0xd8
   (excluded-token B-tree at +0x1b8; token -> outcome IndexMap at +0x8; outcome IndexMap at
   +0x98), the error drop 0x29ec3c0 and the annotation clone 0x2f04f70. Recording stubs: the
   lag histogram 0x4771f70 (GOT 0x64e7058) and the counter 0x1562120 (GOT 0x64e1028).
2. Each 0x60-byte closure result is handed, as the service hands it (reply tag 0x30 at
   0x29745b3, payload = result), to the reply selector 0x2f00c30 of
   RE-015-i3921-info-reply-bytes-115, run from #115 bytes: status and body bytes.
3. The outer future's first poll 0x2981000 (vtable 0x6442e70) runs from #115 bytes with the inner
   poll 0x2978b40 and its destructor 0x29ec2e0 (vtable 0x6442c60) replaced by recording stubs.
4. Static anchors tie the service arm to the closure (0x2976a32 -> 0x297c6e0 boxes the future,
   0x2973ab3 polls it, the only other outcome is Pending; 0x2978baa -> 0x29cfa90 -> 0x2a40320).

Writes observations.txt (stdout) and vectors.tsv.
"""
import importlib.util
import pathlib
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P = _load("perp_annotation_115", "research/work-items/RE-015-i3921-perp-annotation-115/replay.py")
D, R = P.D, P.R

cs = Cs(CS_ARCH_X86, CS_MODE_64)
H = X.HEAP_BASE
ARGS, LABEL, COUT = H + 0x200, H + 0x240, H + 0x280      # closure argument, label, output (0x60)
STATE, EXCH, TROWS = H + 0x1000, H + 0x3000, H + 0x4000
NODES, TOKMAP, OUTMAP = H + 0x6000, H + 0x7000, H + 0x7400
FUT, CX, ARC = H + 0x8000, H + 0x8800, H + 0x9000
I64_MIN = P.I64_MIN
CLOSURE, CLASS, CLONE, ERR_DROP = 0x2A40320, 0x3C07600, 0x2F04F70, 0x29EC3C0
HIST, COUNTER = 0x4771F70, 0x1562120
CLOCK_SLOT, FAKE_CLOCK = 0x64E1248, 0xFEED4000
POLL, INNER_POLL, INNER_DROP = 0x2981000, 0x2978B40, 0x29EC2E0
TROW, ANN = 0x158, 0x80                                  # token row size; annotation Option offset
BASE = 0xD8                                              # 0x3c07600's argument: exchange + 0xd8
SET_ROOT, SET_HEIGHT = 0x1B8, 0x1C0                      # excluded tokens, relative to BASE
LEAF_KEYS, LEAF_LEN, LEAF_EDGES = 0x8, 0x62, 0x68        # B-tree node of u64 keys
NANOS_NONE = 1_000_000_000                               # Option<Instant> None niche at state +0x128
REPLY_TAG = 0x30                                         # service reply tag = selector index 46 + 2
NOW = (1000, 500)
XADD, XADD_BYTES = (0x2A4051D, 0x2A40AF6), bytes.fromhex("f0480fc107")                                        # served CLOCK_MONOTONIC time

# Five token rows; annotations on tokens 0..3, none on token 4.
COUNT = 5
ANNOTATIONS = {
    0: (b"Stablecoin", b'USD "coin"', [b"usd", b"stable"], b"USDC"),
    1: (b"", b"", [], None),
    2: (b"x", b"y\n", [], b""),
    3: (b"AI", b"desc", [b"k1"], None),
}
# States: excluded-token set (None = no root; a list = one leaf; a tuple (root, left, right) =
# height 1), token -> outcome link (one IndexMap entry), outcome keys present, timing.
STATES = {
    "plain": {},
    "excluded leaf {1,3}": {"excluded": [1, 3]},
    "excluded height 1 {0,2,3}": {"excluded": ([2], [0], [3])},
    "token 2 -> outcome 7, no outcomes": {"link": (2, 7), "outcomes": []},
    "token 2 -> outcome 7, outcome 7 present": {"link": (2, 7), "outcomes": [7]},
    "token 2 -> outcome 7, outcome 8 present": {"link": (2, 7), "outcomes": [8]},
    "token 4 -> outcome 7, outcome 7 present": {"link": (4, 7), "outcomes": [7]},
    "timed, lag threshold 0": {"timed": 0},
    "timed, lag threshold 5": {"timed": 5},
}
TOKENS = [0, 1, 2, 3, 4, 5, 6, 1 << 32, (1 << 32) + 2, (1 << 64) - 1]


class Run(P.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.clock_calls = 0
        self.recorded = []
        self.classes = []
        self.m.memory.statics[CLOCK_SLOT] = FAKE_CLOCK
        self.m.slots[FAKE_CLOCK] = self.clock
        for target in (HIST, COUNTER):
            self.m.calls[target] = self.m.slots[target] = self.record(target)
        self.m.real = self.m.real - {HIST, COUNTER}
        # Packet-local addition (tools/x86_115.py unchanged): the closure turns the u32 nanosecond
        # field of a Duration into f64 with the 32-bit cvtsi2sd (0x2a4059d, 0x2a407dc), which the
        # shared interpreter halts on. Signed 32-bit source, exact in f64.
        base = self.m.step_vector

        def step_vector(row, op):
            if op == "cvtsi2sd" and not self.m.encoding_rex(row) & 8:
                value = self.m.get(row.b, 4)
                value -= (value & 0x80000000) << 1
                self.m.set_low(row.a[1], X.to_bits(float(value)))
                self.cvt32 += 1
                return None
            return base(row, op)
        self.cvt32 = 0
        self.m.step_vector = step_vector
        # Packet-local addition: the read-lock release `lock xadd qword ptr [rdi], rax`
        # (f0 48 0f c1 07 at 0x2a4051d and 0x2a40af6), which the shared decoder lacks. The next
        # instruction (`and rax, -0xe`) sets the flags it uses.
        step = self.m.step
        for va in XADD:
            require(img.blob[img.offset(va):img.offset(va) + 5] == XADD_BYTES, f"xadd at {va:#x}")
            self.m.cache[va] = X.Insn(va, 5, "lock xadd [rdi], rax")

        def step_xadd(row):
            if row.op != "lock xadd [rdi], rax":
                return step(row)
            at = self.m.regs[X.RDI]
            old = self.m.memory.read(at, 8)
            self.m.memory.write(at, 8, (old + self.m.regs[X.RAX]) & X.MASK[8])
            self.m.regs[X.RAX] = old
            self.m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
            self.xadds += 1
            return row.next
        self.xadds = 0
        self.m.step = step_xadd

    def clock(self, m):
        require(m.regs[X.RDI] == 1, "CLOCK_MONOTONIC")
        self.clock_calls += 1
        m.memory.put_bytes(m.regs[X.RSI], struct.pack("<2Q", *NOW))
        m.regs[X.RAX] = 0

    def record(self, target):
        def hook(m):
            self.recorded.append((target, m.regs[X.RDI]))
        return hook

    def leaf(self, at, keys, edges=None):
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * (LEAF_EDGES + 8 * 12))
        for k, key in enumerate(keys):
            mem.write(at + LEAF_KEYS + 8 * k, 8, key)
        mem.write(at + LEAF_LEN, 2, len(keys))
        for k, child in enumerate(edges or ()):
            mem.write(at + LEAF_EDGES + 8 * k, 8, child)

    def setup(self, st):
        mem = self.m.memory
        mem.put_bytes(STATE, b"\0" * 0xC00)
        mem.put_bytes(EXCH, b"\0" * 0x300)
        mem.put_bytes(TROWS, b"\0" * (TROW * COUNT))
        mem.write(STATE + 0xB00, 8, EXCH)
        mem.write(STATE + 0x128, 4, NANOS_NONE)
        if "timed" in st:                                 # Some(Instant) one second ago
            mem.write(STATE + 0x120, 8, NOW[0] - 1)
            mem.write(STATE + 0x128, 4, NOW[1])
            mem.write(STATE + 0x118, 8, st["timed"])
        mem.write(EXCH + 0xB0, 8, TROWS)
        mem.write(EXCH + 0xB8, 8, COUNT)
        for tok in range(COUNT):
            row = TROWS + TROW * tok
            mem.write(row, 8, 0x5A5A0000 + tok)           # untouched row words
            if tok in ANNOTATIONS:
                self.value(row + ANN, ANNOTATIONS[tok])
            else:
                mem.write(row + ANN, 8, I64_MIN)
        ex = st.get("excluded")
        if isinstance(ex, list):
            self.leaf(NODES, ex)
            mem.write(EXCH + BASE + SET_ROOT, 8, NODES)
        elif isinstance(ex, tuple):
            root, left, right = ex
            self.leaf(NODES + 0x100, left)
            self.leaf(NODES + 0x200, right)
            self.leaf(NODES, root, [NODES + 0x100, NODES + 0x200])
            mem.write(EXCH + BASE + SET_ROOT, 8, NODES)
            mem.write(EXCH + BASE + SET_HEIGHT, 8, 1)
        if "link" in st:
            tok, outcome = st["link"]
            mem.put_bytes(TOKMAP, struct.pack("<3Q", 0x77, tok, outcome))
            mem.write(EXCH + BASE + 0x8, 8, TOKMAP)
            mem.write(EXCH + BASE + 0x10, 8, 1)
            outs = st["outcomes"]
            require(len(outs) <= 1, "one outcome entry at most (hashed lookup not modelled)")
            mem.put_bytes(OUTMAP, b"\0" * 0xA0)
            for k in outs:
                mem.write(OUTMAP + 0x98, 8, k)
            mem.write(EXCH + BASE + 0x98, 8, OUTMAP if outs else 8)
            mem.write(EXCH + BASE + 0xA0, 8, len(outs))
        self.state_blocks = dict(self.heap.live)


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def query(img, st, token, patches=None):
    """Run 0x2a40320; return (result, status, body)."""
    run = Run(img, patches)
    run.setup(STATES[st])
    mem = run.m.memory
    mem.put_bytes(LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(ARGS, struct.pack("<3Q", STATE, LABEL, token))
    mem.put_bytes(COUT, b"\0" * 0x60)
    run.m.run(CLOSURE, {X.RDI: COUT, X.RSI: ARGS})
    require(run.read(STATE + 0x6A8) == 0, "read lock released")
    timed = STATES[st].get("timed")
    require(run.clock_calls == 3 + (timed is not None) + bool(timed), f"clock calls {run.clock_calls}")
    want_hist = [(HIST, STATE + 0x28)] if STATES[st].get("timed") else []
    require(run.recorded == want_hist, f"recorded calls {run.recorded}")
    require(all(a in run.heap.live for a in run.state_blocks), "state blocks untouched")
    new = {a: s for a, s in run.heap.live.items() if a not in run.state_blocks}
    some = run.read(COUT) != I64_MIN
    require(some or not new, "nothing allocated for None")
    payload = mem.bytes_at(COUT, 0x60)
    mem.put_bytes(R.REPLY, b"\0" * 0x100)
    mem.write(R.REPLY, 8, REPLY_TAG)
    mem.put_bytes(R.REPLY + 8, payload)
    mem.put_bytes(R.OUT, b"\0" * 0x90)
    rax = run.m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    require(rax == R.OUT, "selector return")
    require(all(a not in run.heap.live for a in new), "the clone is consumed by the reply")
    rd = lambda o: run.read(R.OUT + o)  # noqa: E731
    status = run.read(R.OUT + R.STATUS, 2)
    body = mem.bytes_at(rd(R.BODY_PTR), rd(R.BODY_LEN)).decode()
    return ("Some" if some else "None"), status, body


def hidden(st):
    """Tokens whose 0x3c07600 class is not 0: excluded, or linked to an outcome."""
    s = STATES[st]
    ex = s.get("excluded")
    out = set(ex) if isinstance(ex, list) else set(x for part in ex for x in part) if ex else set()
    if "link" in s:
        out.add(s["link"][0])
    return out


def model(st, token):
    """The rule this packet reads from #115 (and info-api implements)."""
    if token >= COUNT or token in hidden(st) or token not in ANNOTATIONS:
        return "None"
    return "Some"


def vectors(img, patches=None):
    return [(st, tok, *query(img, st, tok, patches)) for st in STATES for tok in TOKENS]


# ---- part 3: the outer future's first poll
RESULTS = {"Some": 0x0, "None": I64_MIN, "Pending": I64_MIN + 1}


def result_bytes(kind):
    return struct.pack("<Q", RESULTS[kind] or 0x18) + bytes((0x40 + i) & 0xFF for i in range(0x58))


def poll(img, kind, patches=None):
    run = Run(img, patches)
    mem = run.m.memory
    mem.put_bytes(FUT, b"\0" * 0x38)
    words = (0xAAAA, 0xBBBB, 0x1515, 0x2525, 7, ARC)
    for k, v in enumerate(words):
        mem.write(FUT + 8 * k, 8, v)
    seen = {}

    def inner(m):
        box = m.regs[X.RSI]
        seen["box"] = box
        got = [run.read(box + 8 * k) for k in range(4)]
        require(got == [ARC, 0x1515, 0x2525, 7], f"box {[hex(w) for w in got]}")
        require(run.read(box + 0x20, 1) == 0, "inner state 0")
        if kind != "Pending":
            mem.write(box + 0x20, 1, 1)
        m.memory.put_bytes(m.regs[X.RDI], result_bytes(kind))
        m.regs[X.RAX] = m.regs[X.RDI]

    def drop(m):
        seen["dropped"] = m.regs[X.RDI]
    run.m.calls[INNER_POLL] = run.m.slots[INNER_POLL] = inner
    run.m.calls[INNER_DROP] = run.m.slots[INNER_DROP] = drop
    run.m.real = run.m.real - {INNER_POLL, INNER_DROP}
    out = H + 0xA000
    mem.put_bytes(out, b"\0" * 0x60)
    run.m.run(POLL, {X.RDI: out, X.RSI: FUT, X.RDX: CX})
    got = mem.bytes_at(out, 0x60)
    state = run.read(FUT + 0x31, 1)
    if kind == "Pending":
        require(run.read(out) == I64_MIN + 1 and "dropped" not in seen, "pending")
        require(run.read(FUT) == seen["box"] and run.heap.live.get(seen["box"]) == 0x28, "box kept")
        return f"Pending; box kept; state {state}"
    require(seen.get("dropped") == seen["box"], "inner future dropped once ready")
    require(not run.heap.live, f"live blocks after the poll {run.heap.live}")
    return f"out {'equals' if got == result_bytes(kind) else 'DIFFERS from'} the inner result; box freed; state {state}"


def anchors(img, lines):
    def ins(va):
        off = img.offset(va)
        i = next(cs.disasm(img.blob[off:off + 16], va))
        return f"{i.mnemonic} {i.op_str}".strip(), i.bytes.hex()

    rows = [
        # service 0x29738e0, request 46
        (0x2976A32, "call 0x297c6e0", "service arm 46 boxes the tokenAnnotation future"),
        (0x2976A41, "lea rax, [rip + 0x3acc428]", "vtable 0x6442e70 (poll 0x2981000)"),
        (0x2976A52, "jmp 0x2973aae", "to the arm's poll site"),
        (0x2973AB3, "call qword ptr [rax + 0x18]", "service polls the boxed future"),
        (0x2973AC8, "cmp r15, rax", "result word 0 == 0x8000000000000001 (Pending)?"),
        (0x2973ACB, "jne 0x297454a", "otherwise ready: no error test"),
        (0x29745B3, "mov r13d, 0x30", "reply tag 0x30 (selector index 46)"),
        # outer future 0x2981000 -> inner 0x2978b40 -> wrapper 0x29cfa90 -> closure 0x2a40320
        (0x298106E, "lea rax, [rip + 0x3ac1beb]", "inner vtable 0x6442c60 (poll 0x2978b40)"),
        (0x298108D, "movabs rax, 0x8000000000000001", "outer poll: Pending niche"),
        (0x2978B66, "lea rax, [rsi + 0x10]", "inner poll: closure argument 0 = Arc data (state)"),
        (0x2978BAA, "call 0x29cfa90", "inner poll calls the span wrapper"),
        (0x29CFB0A, "call 0x2a40320", "wrapper: closure (first site)"),
        (0x29D02AE, "call 0x2a40320", "wrapper: closure (second site)"),
        # closure 0x2a40320
        (0x2A4045A, "mov rbp, qword ptr [r15 + 0xb00]", "exchange pointer"),
        (0x2A40466, "cmp rsi, qword ptr [rbp + 0xb8]", "token >= token count ..."),
        (0x2A4046D, "jae 0x2a40489", "... answers None"),
        (0x2A40476, "call qword ptr [rip + 0x3aa4a4c]", "token class 0x3c07600 (GOT 0x64e4ec8)"),
        (0x2A40483, "je 0x2a40b14", "class 0 -> the token row"),
        (0x2A40489, "mov word ptr [rsp + 0x30], 0xfa", "class != 0: error 0xfa ..."),
        (0x2A40495, "call 0x29ec3c0", "... dropped"),
        (0x2A4049A, "mov qword ptr [rsp + 0x30], r12", "... and None (i64::MIN)"),
        (0x2A40B28, "imul rcx, rcx, 0x158", "0x158-byte token rows"),
        (0x2A40B2F, "cmp qword ptr [rax + rcx + 0x80], r12", "annotation absent -> None"),
        (0x2A40B4D, "call qword ptr [rip + 0x3aa6265]", "annotation clone 0x2f04f70 (GOT 0x64e6db8)"),
        (0x2A408BB, "mov r13, qword ptr [r15 + 0xb00]", "timed path: same lookup"),
        (0x2A408D7, "call qword ptr [rip + 0x3aa45eb]", "timed path: token class"),
        (0x2A4071A, "call qword ptr [rip + 0x3aa6938]", "lag histogram 0x4771f70 (GOT 0x64e7058)"),
        # 0x3c07600
        (0x3C07610, "mov rax, qword ptr [rdi + 0x1b8]", "excluded-token B-tree root"),
        (0x3C07680, "mov al, 1", "in the set: class 1"),
        (0x3C076A0, "cmp rdx, qword ptr [rcx + 8]", "one linked token: key compare"),
        (0x3C07717, "sete al", "one outcome: present -> class 2 ..."),
        (0x3C0771A, "inc al", "... absent -> class 1"),
        (0x3C0771E, "xor eax, eax", "not excluded, not linked: class 0"),
    ]
    bad = []
    for va, want, note in rows:
        got, raw = ins(va)
        if got != want:
            bad.append(f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {raw} {got} ; {note}")
    require(not bad, "anchors: " + "; ".join(bad))
    rel = img.relative()
    for slot, target in [(0x64E4EC8, CLASS), (0x64E6DB8, CLONE), (0x64E7058, HIST), (0x64E1028, COUNTER)]:
        require(rel.get(slot) == target, f"GOT {slot:#x}")
        lines.append(f"GOT {slot:#x} -> {target:#x}")
    for vt, poll_fn, drop_fn, size in [(0x6442E70, POLL, 0x29F1580, 0x38), (0x6442C60, INNER_POLL, INNER_DROP, 0x28)]:
        words = [struct.unpack_from("<Q", img.blob, img.offset(vt + 8 * k))[0] for k in range(3)]
        require(rel.get(vt) == drop_fn and rel.get(vt + 0x18) == poll_fn and words[1:] == [size, 8], f"vtable {vt:#x}")
        lines.append(f"vtable {vt:#x}: drop {drop_fn:#x} size {size:#x} align 8 poll {poll_fn:#x}")
    for va in (CLOSURE, CLASS, POLL, INNER_POLL, 0x29CFA90, 0x297C6E0, ERR_DROP, CLONE):
        start, end = img.exact_fde(va)
        require(start == va, f"FDE {va:#x}")
        lines.append(f"FDE {start:#x}..{end:#x} ({end - start} B)")


CONTROLS = [  # (label, patches): each must change the recorded vectors or fail the run
    ("count compare jae -> jb", {0x2A4046D: 0x72}),
    ("class test je -> jne", {0x2A40483: 0x85}),
    ("absent-annotation je -> jne", {0x2A40B37: 0x85}),
    ("row size 0x158 -> 0x150", {0x2A40B2B: 0x50}),
    ("class: set hit mov al, 1 -> 0", {0x3C07681: 0x00}),
    ("class: linked key compare jne -> je", {0x3C076A4: 0x74}),
    ("class: one-outcome inc al -> nop nop", {0x3C0771A: 0x90, 0x3C0771B: 0x90}),
    ("timed path class test je -> jne", {0x2A408E4: 0x85}),
]
POLL_CONTROLS = [
    ("outer poll Pending niche 0x..01 -> 0x..02", {0x298108F: 0x02}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# static anchors"]
    anchors(img, lines)
    lines.append(f"# {COUNT} token rows; annotations on tokens 0..3, none on token 4")
    vec = vectors(img)
    for st, tok, result, status, body in vec:
        require(result == model(st, tok), f"{st} {tok}: {result}")
        lines.append(f"{st:42} token {tok:<20} -> {result}; reply {status} {body}")
    rows = ["state\ttoken\tresult\tstatus\tbody"] + [f"{s}\t{t}\t{r}\t{c}\t{b}" for s, t, r, c, b in vec]
    (HERE / "vectors.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    pv = [(kind, poll(img, kind)) for kind in RESULTS]
    for kind, got in pv:
        lines.append(f"poll inner {kind:7} -> {got}")
        if kind == "Pending":
            require(got == "Pending; box kept; state 3", "pending poll")
        else:
            require(got == "out equals the inner result; box freed; state 1", f"forward {kind}")

    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked, P.PanicCalled) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    for label, patches in POLL_CONTROLS:
        try:
            changed = [(k, poll(img, k, patches)) for k in RESULTS] != pv
            how = "poll results differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
