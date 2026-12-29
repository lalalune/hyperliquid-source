#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 answers for a perpAnnotation request, from the coin to the body.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. Four parts:

1. The query 0x297bfa0 runs from #115 bytes on a modelled state: the PerpDexs registry of
   RE-015-i3921-dex-refusal-115 (0x510-byte rows at state +0x1330, real lookup 0x446af70), each
   row's perp names (row +8/+0x10, 0x20-byte entries) and DEX index (row +0x50) read by the real
   PerpDex::parse_perp 0x421a8b0, and the per-DEX annotation store (0x200-byte rows at state
   +0x4638, count +0x4640; the map at row +0x1e0 is either a VecDeque searched by the real
   0x24ca3d0 or a B-tree searched inline). The char searcher 0x43cd290 and the annotation clone
   0x2f04f70 run from #115 bytes too. Nothing in the query is stubbed.
2. Every accepted answer is handed, as the service hands it (reply tag 0x2d, payload = result
   +8), to the reply selector 0x2f00c30 of RE-015-i3921-info-reply-bytes-115, run from #115
   bytes: status and body bytes. The refused answers are the error reply of
   RE-015-i3921-dex-refusal-115 (re-run here): status 500, body null.
3. The outer request future's first poll 0x297d420 (vtable 0x64432f0) runs from #115 bytes with
   its inner future's poll 0x297abc0 and destructor 0x29e1380 replaced by recording stubs.
4. Static anchors tie the inner poll to 0x297bfa0 (0x297abc0 -> 0x29b1360 -> 0x2a48550 ->
   0x297bfa0, each copying the 0x70-byte result) and the result to the service (0x297559f:
   tag 0x1a2 -> reply tag 0x2d; any other tag -> the error join, output tag 0x39).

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


D = _load("dex_refusal_115", "research/work-items/RE-015-i3921-dex-refusal-115/replay.py")
R = D.R

cs = Cs(CS_ARCH_X86, CS_MODE_64)
H = X.HEAP_BASE
QUERY, STATE, ROWS, ROW = D.QUERY, D.STATE, D.ROWS, D.ROW
QOUT = H + 0x200                                         # query output (0x70 bytes)
STORE = H + 0x6000                                       # annotation store rows, 0x200 bytes each
PERPS = H + 0x9800                                       # perp-name vectors and their text
NODES = H + 0xE000                                       # B-tree nodes
I64_MIN = D.I64_MIN
QUERY_FN, SPLIT, LOOKUP, PARSE, SEARCH, CLONE = 0x297BFA0, 0x43CD290, 0x446AF70, 0x421A8B0, 0x24CA3D0, 0x2F04F70
POLL, INNER_POLL, INNER_DROP = 0x297D420, 0x297ABC0, 0x29E1380
PANIC_SLOT, FAKE_PANIC = 0x64DF6A0, 0xFEED3000
STORE_PTR, STORE_LEN, SROW, MAP = 0x4638, 0x4640, 0x200, 0x1E0
VAL, ELEM = 0x70, 0x78                                   # annotation value; deque element (u64 key, value)
KEYS, LEN, EDGES = 0x4D8, 0x532, 0x538                   # B-tree node: values at +0, keys u64, len u16
REPLY_TAG = 0x2D                                         # service reply tag = selector index 43 + 2


class PanicCalled(Exception):
    pass


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


# ---- modelled state
REG = D.REG                                             # niche (main), abc, xyz, niche
PERP_NAMES = {0: [b"BTC", b"ETH", b"SOL"], 1: [b"abc:FOO", b"abc:BAR", b"abc:x:y"], 2: [b"xyz:QQ"], 3: []}
ANNOTATIONS = {                                         # asset -> (category, description, keywords, display)
    0: (b"Layer 1", b'Bitcoin "digital gold"', [b"pow", b"store"], b"BTC"),
    2: (b"", b"", [], None),
    10000: (b"x", b"y\n", [], b""),
    10001: (b"AI", b"desc", [b"k1"], None),
}
# Store row maps: 0 a VecDeque {0, 2} whose ring wraps (cap 3, head 2); 1 a height-1 B-tree
# root [10001], leaves [10000] and [10002 absent -> empty right leaf]; 2 a B-tree with no root;
# 3 an empty VecDeque.


class Run(D.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.state_blocks = {}
        self.m.memory.statics[PANIC_SLOT] = FAKE_PANIC
        self.m.slots[FAKE_PANIC] = self.panic

    def panic(self, m):
        raise PanicCalled(f"unwrap_failed (GOT {PANIC_SLOT:#x}), message length {m.regs[X.RSI]}")

    def string(self, at, text):
        mem = self.m.memory
        if text:
            p = self.heap.take(len(text))
            mem.put_bytes(p, text)
            mem.put_bytes(at, struct.pack("<3Q", len(text), p, len(text)))
        else:
            mem.put_bytes(at, struct.pack("<3Q", 0, 1, 0))

    def value(self, at, ann):
        category, description, keywords, display = ann
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * VAL)
        self.string(at, category)
        self.string(at + 0x18, description)
        if keywords:
            buf = self.heap.take(24 * len(keywords))
            for i, k in enumerate(keywords):
                self.string(buf + 24 * i, k)
            mem.put_bytes(at + 0x30, struct.pack("<3Q", len(keywords), buf, len(keywords)))
        else:
            mem.put_bytes(at + 0x30, struct.pack("<3Q", 0, 8, 0))
        if display is None:
            mem.put_bytes(at + 0x48, struct.pack("<3Q", I64_MIN, 0, 0))
        else:
            self.string(at + 0x48, display)
        mem.put_bytes(at + 0x60, struct.pack("<2Q", 0x1111, 0x2222))   # clock words, not cloned

    def perps(self):
        mem = self.m.memory
        at = PERPS
        for row, names in PERP_NAMES.items():
            vec, at = at, at + 0x20 * max(len(names), 1)
            for i, name in enumerate(names):
                text, at = at, at + 0x20
                mem.put_bytes(text, name)
                mem.put_bytes(vec + 0x20 * i, struct.pack("<4Q", len(name), text, len(name), 0x77))
            base = ROWS + ROW * row
            mem.write(base + 8, 8, vec)
            mem.write(base + 0x10, 8, len(names))
            mem.write(base + 0x50, 8, row)

    def deque(self, row, keys, cap, head, at):
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * (ELEM * max(cap, 1)))
        for k, key in enumerate(sorted(keys)):
            slot = at + ELEM * ((head + k) % cap)
            mem.write(slot, 8, key)
            self.value(slot + 8, ANNOTATIONS[key])
        for k, v in enumerate((cap, at if cap else 8, head, len(keys))):
            mem.write(row + MAP + 8 * k, 8, v)

    def node(self, at, keys, edges=None):
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * (EDGES + (8 * 12 if edges else 0)))
        for k, key in enumerate(keys):
            mem.write(at + KEYS + 8 * k, 8, key)
            self.value(at + VAL * k, ANNOTATIONS[key])
        mem.write(at + LEN, 2, len(keys))
        for k, child in enumerate(edges or ()):
            mem.write(at + EDGES + 8 * k, 8, child)

    def setup(self, store_rows=4):
        self.registry(REG)
        self.perps()
        mem = self.m.memory
        mem.put_bytes(STORE, b"\0" * (SROW * 4))
        self.deque(STORE, [0, 2], cap=3, head=2, at=NODES + 0x3000)
        left, right, root = NODES, NODES + 0x800, NODES + 0x1000
        self.node(left, [10000])
        self.node(right, [])
        self.node(root, [10001], [left, right])
        for k, v in enumerate((I64_MIN, root, 1, 2)):
            mem.write(STORE + SROW + MAP + 8 * k, 8, v)
        for k, v in enumerate((I64_MIN, 0, 0, 0)):
            mem.write(STORE + 2 * SROW + MAP + 8 * k, 8, v)
        self.deque(STORE + 3 * SROW, [], cap=0, head=0, at=NODES + 0x4000)
        mem.write(STATE + STORE_PTR, 8, STORE)
        mem.write(STATE + STORE_LEN, 8, store_rows)
        self.state_blocks = dict(self.heap.live)


def text(b):
    return b.decode("utf-8", "replace")


def query(img, coin, patches=None, store_rows=4):
    """Run 0x297bfa0; return (result text, reply status, reply body)."""
    run = Run(img, patches)
    run.setup(store_rows)
    ptr = run.query(coin, False)
    mem = run.m.memory
    mem.put_bytes(QOUT, b"\0" * 0x70)
    try:
        run.m.run(QUERY_FN, {X.RDI: QOUT, X.RSI: QUERY, X.RDX: STATE})
    except PanicCalled as err:
        return f"panic: {err}", "-", "-"
    require(ptr not in run.heap.live, "coin freed")
    tag = run.read(QOUT, 2)
    new = {a: s for a, s in run.heap.live.items() if a not in run.state_blocks}
    require(all(a in run.heap.live for a in run.state_blocks), "state blocks untouched")
    if tag == 0x68:
        cap, cptr, n = run.read(QOUT + 8), run.read(QOUT + 0x10), run.read(QOUT + 0x18)
        copy = mem.bytes_at(cptr, n) if n else b""
        require(copy == coin and cap == n, "0x68 carries an owned copy of the coin")
        require(new == ({cptr: n} if n else {}), f"only the copy is new: {new}")
        return f"Err 0x68 (coin not in that DEX; copy {text(copy)!r})", 500, "null"
    if tag == 0x158:
        require(not new, "nothing allocated")
        return f"Err 0x158 len={run.read(QOUT + 0x18)}", 500, "null"
    if tag != 0x1A2:
        require(not new, "nothing allocated")
        return f"Err {tag:#x}", 500, "null"
    # Ok(Option<Annotation>): hand the payload to the reply selector as the service does.
    payload = mem.bytes_at(QOUT + 8, 0x60)
    some = run.read(QOUT + 8) != I64_MIN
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
    return ("Ok(Some)" if some else "Ok(None)"), status, body


COINS = [
    b"BTC", b"ETH", b"SOL", b"abc:FOO", b"abc:BAR", b"abc:x:y", b"xyz:QQ",
    b"FOO", b"abc:BTC", b":BTC", b"xyz", b"", b"abc:", b"BTC:", b"nope:BTC", b"ABC:FOO",
    b"x" * 100, b"abc:" + b"q" * 96, b"x" * 101, b"abc:" + b"q" * 97,
]


def model(coin):
    """The rule this packet reads from #115 (and info-api implements)."""
    if len(coin) > 100:
        return "Err 0x158"
    dex = coin.split(b":", 1)[0] if b":" in coin else b""
    index = {b"": 0, b"abc": 1, b"xyz": 2}.get(dex)
    if index is None:
        return "Err 0x156"
    if coin not in PERP_NAMES[index]:
        return "Err 0x68"
    asset = 10000 * index + PERP_NAMES[index].index(coin)
    return "Ok(Some)" if asset in ANNOTATIONS else "Ok(None)"


def vectors(img, patches=None):
    return [(coin, *query(img, coin, patches)) for coin in COINS]


# ---- part 3: the outer future's first poll
FUT, CX = H + 0x7000, H + 0x7800
RESULTS = {"Ok": 0x1A2, "Err 0x68": 0x68, "Err 0x156": 0x156, "Pending": 0x1A3}


def result_bytes(kind):
    return struct.pack("<HHI", RESULTS[kind], 0, 0) + bytes((0x40 + i) & 0xFF for i in range(0x70 - 8))


def poll(img, kind, patches=None):
    run = Run(img, patches)
    mem = run.m.memory
    coin = b"abc:FOO"
    ptr = run.heap.take(len(coin))
    mem.put_bytes(ptr, coin)
    mem.put_bytes(FUT, b"\0" * 0x48)
    for k, v in enumerate((len(coin), ptr, len(coin), 0x18181818, 0x20202020, STATE)):
        mem.write(FUT + 8 * k, 8, v)
    seen = {}

    def inner(m):
        box = m.regs[X.RSI]
        seen["box"] = box
        words = [run.read(box + 8 * k) for k in range(6)]
        require(words == [len(coin), ptr, len(coin), 0x18181818, 0x20202020, STATE], f"box {words}")
        require(run.read(box + 0x30, 1) == 0, "inner state 0")
        if kind != "Pending":
            run.heap.live.pop(ptr)                    # the query frees the coin (0x297c3a6)
            mem.write(box + 0x30, 1, 1)
        m.memory.put_bytes(m.regs[X.RDI], result_bytes(kind))
        m.regs[X.RAX] = m.regs[X.RDI]

    def drop(m):
        seen["dropped"] = m.regs[X.RDI]
    run.m.calls[INNER_POLL] = run.m.slots[INNER_POLL] = inner
    run.m.calls[INNER_DROP] = run.m.slots[INNER_DROP] = drop
    run.m.real = run.m.real - {INNER_POLL, INNER_DROP}
    mem.put_bytes(D.OUT, b"\0" * 0x70)
    run.m.run(POLL, {X.RDI: D.OUT, X.RSI: FUT, X.RDX: CX})
    got = mem.bytes_at(D.OUT, 0x70)
    state = run.read(FUT + 0x40, 1)
    if kind == "Pending":
        require(run.read(D.OUT, 2) == 0x1A3 and "dropped" not in seen, "pending")
        require(run.read(FUT + 0x30) == seen["box"] and run.heap.live.get(seen["box"]) == 0x38, "box kept")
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
        # service 0x29738e0, request 43
        (0x29758F6, "call 0x297cbc0", "service arm 43 boxes the perpAnnotation future"),
        (0x2975905, "lea rax, [rip + 0x3acd9e4]", "vtable 0x64432f0 (poll 0x297d420)"),
        (0x2975916, "jmp 0x297448e", "to the arm's poll site"),
        (0x2974493, "call qword ptr [rax + 0x18]", "service polls the boxed future"),
        (0x297449C, "cmp r13, 0x1a3", "Pending?"),
        (0x29744A3, "jne 0x297559f", "ready -> 0x297559f"),
        (0x2975610, "cmp r13d, 0x1a2", "tag 0x1a2 (Ok) ..."),
        (0x2975617, "jne 0x2975650", "... otherwise the error path"),
        (0x2975623, "mov r13d, 0x2d", "reply tag 0x2d (selector index 43)"),
        (0x2975675, "jmp 0x29754e4", "error path joins the service error"),
        (0x29754F8, "mov r13d, 0x39", "error join: service output tag 0x39"),
        (0x2975C0C, "mov qword ptr [r14], r13", "output tag"),
        (0x2975C0F, "mov qword ptr [r14 + 8], rax", "output word 8 = result word 8 (payload)"),
        # outer future 0x297d420 -> inner 0x297abc0 -> wrapper 0x29b1360 -> closure 0x2a48550
        (0x297D4A3, "lea rax, [rip + 0x3ac5676]", "inner vtable 0x6442b20 (poll 0x297abc0)"),
        (0x297D5C5, "movaps xmmword ptr [r14], xmm0", "outer poll copies the 0x70-byte result"),
        (0x297AC30, "call 0x29b1360", "inner poll calls the span wrapper"),
        (0x297AC7F, "movaps xmmword ptr [r14], xmm0", "inner poll copies the 0x70-byte result"),
        (0x29B13EB, "call 0x2a48550", "wrapper: closure on its own output (no span)"),
        (0x29B1B8C, "call 0x2a48550", "wrapper: closure on its own output (span, r14 = [rsp+0x70])"),
        (0x29B143B, "mov qword ptr [rsp + 0x70], r14", "wrapper saves its output pointer"),
        (0x2A486DA, "mov rdx, qword ptr [r14 + 0xb00]", "closure: state pointer from +0xb00"),
        (0x2A486F4, "call 0x297bfa0", "closure: query call 1"),
        (0x2A48AEC, "call 0x297bfa0", "closure: query call 2"),
        (0x2A48A3C, "movaps xmmword ptr [rbx], xmm0", "closure copies the result to its output"),
        # query 0x297bfa0
        (0x297BFBF, "cmp r12, 0x65", "a coin of 101 bytes or more ..."),
        (0x297C181, "mov word ptr [r15], 0x158", "... fails with 0x158"),
        (0x297BFF8, "movabs rax, 0x3a0000003a", "char searcher for ':'"),
        (0x297C01A, "call 0x43cd290", "first ':' (CharSearcher)"),
        (0x297C03E, "cmovne rdx, r14", "DEX name = coin before the ':', else empty"),
        (0x297C04A, "call qword ptr [rip + 0x3b6aa18]", "PerpDexs::get_by_name (GOT 0x64e6a68)"),
        (0x297C074, "call qword ptr [rip + 0x3b6a93e]", "PerpDex::parse_perp 0x421a8b0 (GOT 0x64e69b8) on the whole coin"),
        (0x297C093, "movabs rcx, 0x346dc5d63886594b", "asset / 10000 ..."),
        (0x297C0AA, "cmp rbp, qword ptr [r13 + 0x4640]", "... indexes the annotation store (else unwrap panic)"),
        (0x297C28B, "call 0x24ca3d0", "VecDeque search"),
        (0x297C128, "cmp r12, qword ptr [rsi + rcx*8 + 0x4e0]", "B-tree search (inline)"),
        (0x297C2EE, "call qword ptr [rip + 0x3b6aac4]", "annotation clone 0x2f04f70 (GOT 0x64e6db8)"),
        (0x297C34B, "movabs rcx, 0x8000000000000000", "absent: None"),
        (0x297C393, "mov word ptr [r15], 0x1a2", "Ok"),
        (0x297C248, "mov word ptr [r15], ax", "lookup errors forwarded with their tag"),
    ]
    bad = []
    for va, want, note in rows:
        got, raw = ins(va)
        if got != want:
            bad.append(f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {raw} {got} ; {note}")
    require(not bad, "anchors: " + "; ".join(bad))
    rel = img.relative()
    for slot, target in [(0x64E6A68, LOOKUP), (0x64E69B8, PARSE), (0x64E6DB8, CLONE)]:
        require(rel.get(slot) == target, f"GOT {slot:#x}")
        lines.append(f"GOT {slot:#x} -> {target:#x}")
    for vt, poll_fn, drop_fn in [(0x64432F0, POLL, 0x29E1040), (0x6442B20, INNER_POLL, INNER_DROP)]:
        words = [struct.unpack_from("<Q", img.blob, img.offset(vt + 8 * k))[0] for k in range(3)]
        require(rel.get(vt) == drop_fn and rel.get(vt + 0x18) == poll_fn and words[2] == 8, f"vtable {vt:#x}")
        lines.append(f"vtable {vt:#x}: drop {drop_fn:#x} size {words[1]:#x} align 8 poll {poll_fn:#x}")
    for va in (QUERY_FN, POLL, INNER_POLL, 0x29B1360, 0x2A48550, 0x297CBC0, SPLIT, LOOKUP, PARSE, SEARCH, CLONE):
        start, end = img.exact_fde(va)
        require(start == va, f"FDE {va:#x}")
        lines.append(f"FDE {start:#x}..{end:#x} ({end - start} B)")


CONTROLS = [  # (label, patches): each must change the recorded vectors or fail the run
    ("coin bound 0x65 -> 0x66", {0x297BFC2: 0x66}),
    ("separator ':' -> ';'", {0x297BFFA: 0x3B, 0x297BFFE: 0x3B}),
    ("DEX prefix pointer cmovne -> cmove", {0x297C040: 0x44}),
    ("parse_perp result jne -> je", {0x297C089: 0x84}),
    ("B-tree hit je -> jne", {0x297C14C: 0x85}),
    ("VecDeque search result jne -> je", {0x297C29D: 0x84}),
    ("asset divisor 10000 -> 20000 (shr 0xb -> 0xc)", {0x297C0A9: 0x0C}),
]
POLL_CONTROLS = [
    ("outer poll Pending compare 0x1a3 -> 0x1a2", {0x297D4D0: 0xA2}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# static anchors"]
    anchors(img, lines)
    lines.append("# registry rows: niche (main, perps BTC ETH SOL), abc (abc:FOO abc:BAR abc:x:y), "
                 "xyz (xyz:QQ), niche; annotations on assets 0, 2 (wrapped VecDeque), 10000, 10001 "
                 "(height-1 B-tree), none on row 2 (no root) or row 3 (empty VecDeque)")
    vec = vectors(img)
    for coin, result, status, body in vec:
        require(result.split(" (")[0].split(" len=")[0] == model(coin), f"{coin!r}: {result}")
        lines.append(f"query {text(coin)!r:24} -> {result}; reply {status} {body}")
    rows = ["coin\tresult\tstatus\tbody"] + [f"{text(c)}\t{model(c)}\t{s}\t{b}" for c, _, s, b in vec]
    (HERE / "vectors.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    status, key, hv, body = D.respond(img, 4, 500)
    require((status, hv, body) == (500, "application/json", "null"), "error reply")
    lines.append(f"error reply (tag 0x39 -> handler tag 4, RE-015-i3921-dex-refusal-115): status {status} {hv} body {body}")

    short = query(img, b"BTC", store_rows=0)
    require(short[0].startswith("panic"), "store shorter than the registry")
    lines.append(f"query 'BTC' with an empty annotation store -> {short[0]}")

    pv = [(kind, poll(img, kind)) for kind in RESULTS]
    for kind, got in pv:
        lines.append(f"poll inner {kind:9} -> {got}")
        if kind == "Pending":
            require(got == "Pending; box kept; state 3", "pending poll")
        else:
            require(got == "out equals the inner result; box freed; state 1", f"forward {kind}")

    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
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
