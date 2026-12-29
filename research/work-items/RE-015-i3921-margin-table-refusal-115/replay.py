#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: which #115 marginTable requests are refused, and how the refusal reaches HTTP.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. Three parts:

1. The query 0x297c430 runs from #115 bytes with the real PerpDexs::get_by_name 0x446af70
   (GOT 0x64e6a68) and the real custom-map search 0x4556c50 on a modelled registry (rows of 0x510
   bytes at state +0x1330, the machine of RE-015-i3921-dex-refusal-115). Row 0 (main, no name)
   holds a VecDeque map {50, 60} whose ring wraps; row "abc" a two-level B-tree map
   {52, 55, 70, 80, 90}; row "xyz" an empty VecDeque. Only the resolver (GOT 0x64e6dc0) and the
   view copy (GOT 0x64e6dc8), which run after the checks, are recording stubs.
2. The outer request future's poll 0x2968470 (vtable 0x6441a28, boxed by 0x2968330 for request
   34) runs from #115 bytes for its first poll. Its inner future's poll 0x29832c0 (vtable
   0x6443410) and that future's destructor 0x29e2d90 are recording stubs: the poll returns a
   chosen 128-byte query result and frees the name it was given, as 0x297c430 does.
3. Static anchors tie the inner poll to 0x297c430 (0x29832c0 -> vtable 0x6442820 -> 0x297a7d0 ->
   0x29b4ca0 -> 0x2a51d10 -> 0x297c430, each copying the 128-byte result) and the result to the
   service's error join (0x29747b1..0x29747c2 -> 0x29754cd -> output tag 0x39); the handler and
   reply conversion that turn tag 0x39 into status 500 with body null are those of
   RE-015-i3921-dex-refusal-115.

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
OUT, QUERY, STATE = D.OUT, D.QUERY, D.STATE
ROWS, ROW, REGISTRY = D.ROWS, D.ROW, D.REGISTRY
MAPS = H + 0xE000                                       # custom-map storage (deque buffers, nodes)
I64_MIN = D.I64_MIN
QUERY_FN, POLL, INNER_POLL, INNER_DROP = 0x297C430, 0x2968470, 0x29832C0, 0x29E2D90
SEARCH, LOOKUP = 0x4556C50, 0x446AF70
RESOLVE_SLOT, VIEW_SLOT = 0x64E6DC0, 0x64E6DC8
FAKE_RESOLVE, FAKE_VIEW = 0xFEED2000, 0xFEED2008
ELEM = 72                                               # (u32 id, 64-byte table) deque element
LEAF, INTERNAL = 0x2F8, 0x2F8 + 8 * 12                  # B-tree node sizes (keys at +0x2c8)
KEYS, LEN, EDGES = 0x2C8, 0x2F6, 0x2F8


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


class Run(D.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        self.resolved = []
        st = self.m.memory.statics
        st[RESOLVE_SLOT], st[VIEW_SLOT] = FAKE_RESOLVE, FAKE_VIEW
        self.m.slots[FAKE_RESOLVE] = self.resolve
        self.m.slots[FAKE_VIEW] = self.view

    def resolve(self, m):
        self.resolved.append((m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF))
        m.memory.put_bytes(m.regs[X.RDI], struct.pack("<4Q", 0, 1, 0, 0x7AB1E))
        m.regs[X.RAX] = m.regs[X.RDI]

    def view(self, m):
        require(self.read(m.regs[X.RSI] + 0x18) == 0x7AB1E, "view receives the resolved value")
        m.memory.put_bytes(m.regs[X.RDI], struct.pack("<4Q", 0, 1, 0, 0x7AB1E))
        m.regs[X.RAX] = m.regs[X.RDI]

    # ---- custom margin-table maps at row +0x30
    def deque(self, row, ids, cap, head, at):
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * (ELEM * max(cap, 1)))
        for k, ident in enumerate(sorted(ids)):
            mem.write(at + ELEM * ((head + k) % cap), 4, ident)
        for k, v in enumerate((cap, at if cap else 8, head, len(ids))):
            mem.write(row + 0x30 + 8 * k, 8, v)

    def node(self, at, keys, edges=None):
        mem = self.m.memory
        mem.put_bytes(at, b"\0" * (INTERNAL if edges else LEAF))
        for k, key in enumerate(keys):
            mem.write(at + KEYS + 4 * k, 4, key)
        mem.write(at + LEN, 2, len(keys))
        for k, child in enumerate(edges or ()):
            mem.write(at + EDGES + 8 * k, 8, child)

    def btree(self, row, at):
        """Height 1: root [70], leaves [52, 55] and [80, 90]."""
        left, right, root = at, at + 0x400, at + 0x800
        self.node(left, [52, 55])
        self.node(right, [80, 90])
        self.node(root, [70], [left, right])
        for k, v in enumerate((I64_MIN, root, 1)):
            self.m.memory.write(row + 0x30 + 8 * k, 8, v)

    def setup(self):
        self.registry(REG)
        self.deque(ROWS, [50, 60], cap=4, head=3, at=MAPS)        # ring wraps: slots 3, 0
        self.btree(ROWS + ROW, MAPS + 0x1000)
        self.deque(ROWS + 2 * ROW, [], cap=0, head=0, at=MAPS + 0x3000)


REG = D.REG                                         # niche (main), abc, xyz, niche
MAP_OF = {0: [50, 60], 1: [52, 55, 70, 80, 90], 2: []}
DEXES = [("main", b""), ("abc", b"abc"), ("xyz", b"xyz"), ("unknown", b"nope"), ("101 bytes", b"q" * 101)]
IDS = [0, 7, 49, 50, 52, 55, 60, 70, 81, 90, 0xFFFFFFFF]


def query(img, name, ident, patches=None):
    run = Run(img, patches)
    run.setup()
    ptr = run.query(name, False)
    run.m.memory.write(QUERY + 0x18, 4, ident)
    run.m.memory.put_bytes(OUT, b"\0" * 0x80)
    run.m.run(QUERY_FN, {X.RDI: OUT, X.RSI: QUERY, X.RDX: STATE})
    require(ptr not in run.heap.live and not run.heap.live, f"name freed exactly once: {run.heap.live}")
    outer, word8, tag = run.read(OUT), run.read(OUT + 8), run.read(OUT + 0x10, 2)
    require(word8 == 0 and outer in (0, 1), f"result words {outer:#x} {word8:#x}")
    searched = "yes" if SEARCH in run.m.seen else "no"
    if outer == 1:
        require(not run.resolved, "resolver on lookup error")
        return f"Err {tag:#x}", "-", searched
    if tag == 0x16A:
        require(not run.resolved, "resolver on a miss")
        return f"Ok(Err {tag:#x} id={run.read(OUT + 0x14, 4)})", "-", searched
    require(tag == 0x1A2, f"inner tag {tag:#x}")
    (row, rid), = run.resolved
    require(rid == ident, "resolver id")
    return "Ok(Ok)", D.row_index(row), searched


def model(name, ident):
    """The rule this packet reads from #115 (and info-api implements)."""
    rows = {b"": 0, b"abc": 1, b"xyz": 2}
    if name not in rows:
        return "Err 0x156"
    if ident < 50 or ident in MAP_OF[rows[name]]:
        return "Ok(Ok)"
    return f"Ok(Err 0x16a id={ident})"


def vectors(img, patches=None):
    out = []
    for label, name in DEXES:
        for ident in IDS:
            result, row, searched = query(img, name, ident, patches)
            out.append((label, name.decode(), ident, result, row, searched))
    return out


# ---- part 2: the outer future's first poll
FUT, CX = H + 0x3000, H + 0x3800
RESULTS = {  # 128-byte inner results: outer word, word 8, tag, payload
    "Ok(Ok)": (0, 0, 0x1A2, 0x5A5A),
    "Ok(Err 0x16a)": (0, 0, 0x16A, 51),
    "Err 0x156": (1, 0, 0x156, 0),
}


def result_bytes(kind):
    outer, w8, tag, payload = RESULTS[kind]
    body = struct.pack("<QQHHI", outer, w8, tag, 0, payload)
    return body + bytes((0x40 + i) & 0xFF for i in range(0x80 - len(body)))


def poll(img, name_len, kind, patches=None):
    run = Run(img, patches)
    mem = run.m.memory
    name = bytes((0x61 + i % 26) for i in range(name_len))
    ptr = run.heap.take(len(name))
    mem.put_bytes(ptr, name)
    mem.put_bytes(FUT, b"\0" * 0x48)
    for k, v in enumerate((len(name), ptr, len(name), 0x18181818, STATE, STATE + 0x2000)):
        mem.write(FUT + 8 * k, 8, v)
    mem.write(FUT + 0x40, 4, 77)                     # table id
    seen = {}

    def inner(m):
        box = m.regs[X.RSI]
        seen["at"] = box
        seen["box"] = [run.read(box + 8 * k) for k in range(7)] + [run.read(box + 0x48, 1)]
        require(run.read(box + 8) == ptr and run.read(box + 0x10) == len(name), "box carries the name")
        run.heap.live.pop(ptr)                       # the query frees the name (0x297c51f)
        m.memory.put_bytes(m.regs[X.RDI], result_bytes(kind))
        m.regs[X.RAX] = m.regs[X.RDI]

    def drop(m):
        seen["dropped"] = m.regs[X.RDI]
    run.m.calls[INNER_POLL] = run.m.slots[INNER_POLL] = inner
    run.m.calls[INNER_DROP] = run.m.slots[INNER_DROP] = drop
    run.m.real = run.m.real - {INNER_POLL, INNER_DROP}
    mem.put_bytes(OUT, b"\0" * 0x80)
    run.m.run(POLL, {X.RDI: OUT, X.RSI: FUT, X.RDX: CX})
    got = mem.bytes_at(OUT, 0x80)
    require(not run.heap.live, f"live blocks after the poll {run.heap.live}")
    state = run.read(FUT + 0x44, 1)
    if "box" not in seen:
        return f"no inner poll; out {run.read(OUT)},{run.read(OUT + 8)},tag {run.read(OUT + 0x10, 2):#x}; state {state}"
    require(seen.get("dropped") == seen["at"], "inner future dropped once polled")
    same = got == result_bytes(kind)
    return f"inner polled (box id {seen['box'][3] & 0xFFFFFFFF}); out {'equals' if same else 'DIFFERS from'} the inner result; state {state}"


def anchors(img, lines):
    def ins(va):
        off = img.offset(va)
        i = next(cs.disasm(img.blob[off:off + 16], va))
        return f"{i.mnemonic} {i.op_str}".strip(), i.bytes.hex()

    rows = [
        # service 0x29738e0, request 34
        (0x2975AA7, "call 0x2968330", "service arm 34 boxes the marginTable future"),
        (0x2975AB6, "lea rax, [rip + 0x3acbf6b]", "vtable 0x6441a28 (poll 0x2968470)"),
        (0x2973C05, "call qword ptr [rax + 0x18]", "service polls the boxed future"),
        (0x2973C1F, "jne 0x297473a", "not Pending (0x452990 = {2, 0})"),
        (0x297473A, "mov r13, qword ptr [rsp + 0x70]", "r13 = result word 0"),
        (0x297473F, "mov r12, qword ptr [rsp + 0x80]", "r12 = result word 0x10 (tag)"),
        (0x29747B5, "cmp eax, 0x1a2", "tag != 0x1a2 ..."),
        (0x29747BD, "or al, r13b", "... or outer Err"),
        (0x29747C2, "jne 0x29754cd", "-> error join"),
        (0x29747D2, "mov r13d, 0x24", "otherwise reply tag 36 (marginTable)"),
        (0x29754F8, "mov r13d, 0x39", "error join: service output tag 0x39"),
        # outer future 0x2968470
        (0x29684B4, "cmp r12, 0x65", "a DEX name of 101 bytes or more ..."),
        (0x29684DC, "mov bp, 0x158", "... fails with 0x158"),
        (0x29686C0, "mov qword ptr [r14], r15", "result word 0"),
        (0x29686C7, "mov word ptr [r14 + 0x10], bp", "result tag"),
        (0x296858C, "lea rax, [rip + 0x3adae7d]", "inner vtable 0x6443410 (poll 0x29832c0)"),
        (0x298334F, "lea rax, [rip + 0x3abf4ca]", "0x29832c0 boxes vtable 0x6442820 (poll 0x297a7d0)"),
        (0x29834A0, "movdqa xmmword ptr [r14], xmm0", "0x29832c0 copies the 128-byte result"),
        (0x297A843, "call 0x29b4ca0", "0x297a7d0 calls the span wrapper"),
        (0x297A8A2, "movaps xmmword ptr [r14], xmm0", "0x297a7d0 copies the 128-byte result"),
        (0x29B4D2B, "call 0x2a51d10", "wrapper: closure on its own output (no span)"),
        (0x29B54CC, "call 0x2a51d10", "wrapper: closure on its own output (span)"),
        (0x2A51EB3, "call 0x297c430", "closure: query call 1"),
        (0x2A5227A, "call 0x297c430", "closure: query call 2"),
        (0x2A521CA, "movaps xmmword ptr [rbx], xmm0", "closure copies the 128-byte result to its output"),
        # query 0x297c430
        (0x297C45F, "call qword ptr [rip + 0x3b6a603]", "PerpDexs::get_by_name (GOT 0x64e6a68), no length bound"),
        (0x297C50B, "mov qword ptr [r15], 1", "lookup error: outer Err"),
        (0x297C476, "cmp ebp, 0x32", "ids below 50 skip the custom map"),
        (0x297C5AC, "call 0x4556c50", "VecDeque map search"),
        (0x297C565, "cmp ebp, dword ptr [rax + rdx*4 + 0x2cc]", "B-tree map search (inline)"),
        (0x297C5C1, "mov bp, 0x16a", "missing custom id: 0x16a with the id"),
        (0x297C62C, "movaps xmmword ptr [r15], xmm0", "Ok outer words"),
    ]
    bad = []
    for va, text, note in rows:
        got, raw = ins(va)
        if got != text:
            bad.append(f"{va:#x}: {got!r} != {text!r}")
        lines.append(f"{va:#x} {raw} {got} ; {note}")
    require(not bad, "anchors: " + "; ".join(bad))
    rel = img.relative()
    for vt, size, poll_fn, drop_fn in [(0x6441A28, 0x48, POLL, 0x29F1E70), (0x6443410, 0x50, INNER_POLL, INNER_DROP),
                                       (0x6442820, 0x40, 0x297A7D0, 0x29E1D20)]:
        words = [struct.unpack_from("<Q", img.blob, img.offset(vt + 8 * k))[0] for k in range(3)]
        require(rel.get(vt) == drop_fn and rel.get(vt + 0x18) == poll_fn and words[1:] == [size, 8],
                f"vtable {vt:#x}")
        lines.append(f"vtable {vt:#x}: drop {drop_fn:#x} size {size:#x} align 8 poll {poll_fn:#x}")
    data = bytes(img.blob[img.offset(0x452990):img.offset(0x452990) + 16])
    require(data == struct.pack("<QQ", 2, 0), "Pending constant")
    lines.append("0x452990 Pending constant 02 00..")
    for va in (QUERY_FN, POLL, INNER_POLL, 0x297A7D0, 0x29B4CA0, 0x2A51D10, 0x2968330, SEARCH, LOOKUP):
        start, end = img.exact_fde(va)
        require(start == va, f"FDE {va:#x}")
        lines.append(f"FDE {start:#x}..{end:#x} ({end - start} B)")


CONTROLS = [  # (label, patches): each must change the recorded vectors or fail the run
    ("query bound 0x32 -> 0x33", {0x297C478: 0x33}),
    ("B-tree hit je -> jne", {0x297C588: 0x85}),
    ("VecDeque search result je -> jne", {0x297C5B8: 0x85}),
    ("miss tag 0x16a -> 0x16b", {0x297C5C3: 0x6B}),
    ("lookup length compare jne -> je", {0x446AFD6: 0x74}),
]
POLL_CONTROLS = [
    ("outer future bound 0x65 -> 0x66", {0x29684B7: 0x66}),
]


def poll_vectors(img, patches=None):
    out = []
    for n in (100, 101):
        for kind in RESULTS:
            out.append((n, kind, poll(img, n, kind, patches)))
    return out


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# static anchors"]
    anchors(img, lines)
    lines.append("# registry rows: main (niche) map {50,60} as a wrapped VecDeque; abc map "
                 "{52,55,70,80,90} as a height-1 B-tree; xyz empty VecDeque; niche")
    vec = vectors(img)
    for label, name, ident, result, row, searched in vec:
        require(result == model(name.encode(), ident), f"{label} {ident}: {result}")
        lines.append(f"query {label:9} id {ident:<10} -> {result} row {row} 0x4556c50 {searched}")
    head = "dex_case\tdex\tid\tresult\trow"
    rows = [head] + [f"{lbl}\t{n}\t{i}\t{r}\t{w}" for lbl, n, i, r, w, _ in vec]
    (HERE / "vectors.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    pv = poll_vectors(img)
    for n, kind, text in pv:
        lines.append(f"poll name {n} bytes, inner {kind:14} -> {text}")
        if n == 101:
            require(text == "no inner poll; out 1,0,tag 0x158; state 1", f"bound {kind}")
        else:
            require(text == "inner polled (box id 77); out equals the inner result; state 1", f"forward {kind}")

    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    for label, patches in POLL_CONTROLS:
        try:
            changed = poll_vectors(img, patches) != pv
            how = "poll results differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
