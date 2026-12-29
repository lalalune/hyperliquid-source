#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: how node #115 answers a /info request whose DEX name is refused.

Static reading of the pinned ELF plus the shared offline interpreter tools/x86_115.py; the target
is never executed. Three parts:

1. The DEX-name readers of meta (0x297b760), clearinghouseState (0x297bb50) and subAccounts
   (0x297acc0) are run from #115 bytes on a modelled PerpDexs registry (rows of 0x510 bytes at
   state +0x1330). The name lookup 0x446af70 (GOT 0x64e6a68) and its error drop run from #115
   bytes too. Only jemalloc malloc/realloc/sdallocx, libc mem* and bcmp are served, and the
   code that runs after a successful lookup (reply builder, sub-account map, meta projection)
   is replaced by a recording stub.
2. The reply conversion 0x2b92590 is run on the handler's error reply (tag 4) with status 500 and
   with status 200 (control): every function below it runs from #115 bytes.
3. Static anchors tie the reader results to the HTTP status: closure forwarding, the service's
   single error join (output tag 0x39), the handler's tag 0x39 -> reply tag 4 -> status 500 and
   the call to 0x2b92590.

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

_spec = importlib.util.spec_from_file_location(
    "reply_bytes_115", ROOT / "research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)

cs = Cs(CS_ARCH_X86, CS_MODE_64)
H = X.HEAP_BASE
OUT, QUERY, STATE = H + 0x100, H + 0x400, H + 0x1000   # state block spans 0x1000..0x6000
ROWS = H + 0x8000                                      # registry rows, 0x510 bytes each
NAMES = H + 0xC000                                     # name holders (+8 ptr, +0x10 len)
ROW, REGISTRY = 0x510, 0x1330
ROW_NICHE, ROW_NAME = 0x378, 0x4A0
I64_MIN = 0x8000000000000000
USER = bytes.fromhex("5ac99df645f3414876c816caa18b2d234024b487")

META, CLEARINGHOUSE, SUBACCOUNTS = 0x297B760, 0x297BB50, 0x297ACC0
LOOKUP, RESPOND, JSON_NULL = 0x446AF70, 0x2B92590, 0x2E4A270
# Code reached only after a successful lookup: recorded, not interpreted.
STUBS = {0x2F18A60: "meta projection (GOT 0x64e5090)", 0x2B91F90: "clearinghouseState reply builder",
         0x4716880: "sub-account map lookup"}


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


class Run:
    def __init__(self, img, patches=None):
        self.img = img
        self.m, self.heap = R.machine(img, patches)
        self.stubbed = []
        hooks = {}
        dynsym, dynstr = img.named[".dynsym"], img.named[".dynstr"]
        for slot, kind, _, sym in img.relocations():
            if kind in (6, 7) and sym:
                at = struct.unpack_from("<I", img.blob, dynsym["offset"] + 24 * sym)[0] + dynstr["offset"]
                if img.blob[at:img.blob.index(b"\0", at)] == b"bcmp":
                    fake = 0xFEED1000
                    self.m.memory.statics[slot] = fake
                    self.m.slots[fake] = self.bcmp
                    hooks["bcmp"] = slot
        require(hooks.get("bcmp") == 0x64DF9F8, "bcmp slot")
        for target, role in STUBS.items():
            self.m.calls[target] = self.m.slots[target] = self.stub(target)
        self.m.real = self.m.real - set(STUBS)

    def bcmp(self, m):
        a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
        b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = 0 if a == b else 1

    def stub(self, target):
        def hook(m):
            regs = {r: m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX)}
            self.stubbed.append((target, regs))
            if target == 0x4716880:
                m.regs[X.RAX] = 0          # user has no sub-account map: empty answer path
            elif target == 0x2F18A60:
                m.memory.put_bytes(regs[X.RDI], b"\0" * 0x40)
                m.regs[X.RAX] = regs[X.RDI]
            else:
                m.regs[X.RAX] = regs[X.RDI]
        return hook

    def registry(self, rows):
        """rows: list of (name or None). None models a row whose +0x378 word is i64::MIN."""
        mem = self.m.memory
        mem.put_bytes(STATE, b"\0" * 0x5000)
        mem.put_bytes(ROWS, b"\0" * (ROW * len(rows)))
        for i, name in enumerate(rows):
            row = ROWS + ROW * i
            if name is None:
                mem.write(row + ROW_NICHE, 8, I64_MIN)
                mem.write(row + ROW_NAME, 8, 0xDEAD0000 + i)   # never read for a skipped row
            else:
                holder, text = NAMES + 0x40 * i, NAMES + 0x1000 + 0x80 * i
                mem.put_bytes(text, name)
                mem.write(holder + 8, 8, text)
                mem.write(holder + 0x10, 8, len(name))
                mem.write(row + ROW_NICHE, 8, 0)
                mem.write(row + ROW_NAME, 8, holder)
        mem.write(STATE + REGISTRY, 8, len(rows))
        mem.write(STATE + REGISTRY + 8, 8, ROWS)
        mem.write(STATE + REGISTRY + 0x10, 8, len(rows))

    def query(self, name, with_user):
        mem = self.m.memory
        mem.put_bytes(QUERY, b"\0" * 0x40)
        cap = max(len(name), 1)
        ptr = self.heap.take(cap)
        mem.put_bytes(ptr, name)
        mem.write(QUERY, 8, cap)
        mem.write(QUERY + 8, 8, ptr)
        mem.write(QUERY + 0x10, 8, len(name))
        if with_user:
            mem.put_bytes(QUERY + 0x18, USER)
        return ptr

    def read(self, at, n=8):
        return self.m.memory.read(at, n)


def row_index(ptr):
    if ptr is None:
        return "-"
    require((ptr - ROWS) % ROW == 0, f"row pointer {ptr:#x}")
    return str((ptr - ROWS) // ROW)


def reader(img, kind, rows, name, patches=None):
    run = Run(img, patches)
    run.registry(rows)
    ptr = run.query(name, kind != "meta")
    run.m.memory.put_bytes(OUT, b"\0" * 0x80)
    entry = {"meta": META, "clearinghouseState": CLEARINGHOUSE, "subAccounts": SUBACCOUNTS}[kind]
    run.m.run(entry, {X.RDI: OUT, X.RSI: QUERY, X.RDX: STATE})
    require(ptr not in run.heap.live and not run.heap.live, f"name freed exactly once: {run.heap.live}")
    row = "-"
    if kind == "clearinghouseState":
        disc = run.read(OUT)
        require(disc in (0, 1), f"discriminant {disc}")
        if disc == 1:
            tag, extra = run.read(OUT + 0x10, 2), run.read(OUT + 0x28)
            require(not run.stubbed, "builder called on error")
            return f"Err {tag:#x}" + (f" len={extra}" if tag == 0x158 else ""), row
        (target, regs), = run.stubbed
        require(target == 0x2B91F90 and regs[X.RDI] == OUT + 8, "builder call")
        require(run.m.memory.bytes_at(regs[X.RSI], 20) == USER, "builder user")
        require(run.read(regs[X.RCX] + 8) == STATE, "builder scope state")
        return "Ok", row_index(regs[X.RDX])
    tag = run.read(OUT, 2)
    if tag != 0x1A2:
        require(not run.stubbed, "success path entered on error")
        extra = run.read(OUT + 0x18) if kind == "meta" else None
        return f"Err {tag:#x}" + (f" len={extra}" if tag == 0x158 and kind == "meta" else ""), row
    (target, regs), = run.stubbed
    if kind == "meta":
        require(target == 0x2F18A60 and regs[X.RDX] == STATE + 0x90, "meta projection call")
        return "Ok", row_index(regs[X.RSI])
    require(target == 0x4716880 and regs[X.RDI] == STATE + 0x47C8, "sub-account map call")
    require(run.m.memory.bytes_at(regs[X.RSI], 20) == USER, "sub-account user")
    require(run.read(OUT + 8) == I64_MIN, "absent sub-account list")
    return "Ok", "-"


REG = [None, b"abc", b"xyz", None]          # row 0 main-like (niche), two HIP-3 names, one niche row
NAMES_TRIED = [
    ("empty", b""), ("abc", b"abc"), ("xyz", b"xyz"), ("prefix ab", b"ab"), ("longer abcd", b"abcd"),
    ("case ABC", b"ABC"), ("unknown", b"perp"), ("100 bytes", b"q" * 100), ("101 bytes", b"q" * 101),
]


def vectors(img, patches=None):
    out = []
    for kind in ("meta", "clearinghouseState", "subAccounts"):
        for label, name in NAMES_TRIED:
            result, row = reader(img, kind, REG, name, patches)
            out.append((kind, label, name.decode(), result, row))
    return out


def respond(img, tag, status, patches=None):
    run = Run(img, patches)
    reply = H + 0x2000
    run.m.memory.put_bytes(reply, b"\0" * 0x100)
    run.m.memory.write(reply, 8, tag)
    run.m.memory.put_bytes(OUT, b"\0" * 0x80)
    rax = run.m.run(RESPOND, {X.RDI: OUT, X.RSI: reply, X.RDX: status})
    require(rax == OUT, "respond return")
    # http::Response as written here (observed): HeaderMap entries cap/ptr/len at +0x18/+0x20/+0x28,
    # indices ptr/len at +0x48/+0x50, status u16 at +0x68, boxed body (data, vtable) at +0x70/+0x78.
    # The boxed body is a Bytes (vtable, ptr, len, shared). A bucket is 0x68 bytes; the value
    # Bytes and the key repr sit where RE-015-i3921-info-reply-bytes-115 found them.
    rd = lambda o: run.read(OUT + o)  # noqa: E731
    entries, n = rd(0x20), rd(0x28)
    require(n == 1, f"header entries {n}")
    hv = run.m.memory.bytes_at(run.read(entries + R.BUCKET_VALUE_PTR), run.read(entries + R.BUCKET_VALUE_LEN))
    key = "%d/%d" % (run.read(entries + R.BUCKET_KEY_TAG), run.read(entries + R.BUCKET_KEY_STD, 1))
    boxed = rd(0x70)
    body_ptr, body_len, shared = run.read(boxed + 8), run.read(boxed + 0x10), run.read(boxed + 0x18)
    body = run.m.memory.bytes_at(body_ptr, body_len)
    live = {body_ptr: 128, shared: 24, boxed: 32, rd(0x48): rd(0x50) * 4, entries: rd(0x18) * 0x68}
    require(run.heap.live == live, f"live blocks {({hex(a): s for a, s in run.heap.live.items()})}")
    return run.read(OUT + 0x68, 2), key, hv.decode(), body.decode()


def anchors(img, lines):
    def ins(va):
        off = img.offset(va)
        i = next(cs.disasm(img.blob[off:off + 16], va))
        return f"{i.mnemonic} {i.op_str}".strip(), i.bytes.hex()

    rows = [
        # readers
        (0x297B77B, "cmp r12, 0x65", "meta: a name of 101 bytes or more is refused"),
        (0x297B798, "mov word ptr [r15], 0x158", "meta: tag 0x158"),
        (0x297BB6E, "cmp r12, 0x65", "clearinghouseState: same bound"),
        (0x297BB8B, "mov word ptr [r15 + 0x10], 0x158", "clearinghouseState: tag 0x158 at +0x10"),
        (0x297BB92, "mov qword ptr [r15], 1", "clearinghouseState: Err discriminant 1"),
        (0x297ACFB, "cmp rcx, 0x64", "subAccounts: same bound (jbe)"),
        (0x297AD01, "mov word ptr [rbx], 0x158", "subAccounts: tag 0x158"),
        (0x446AFC8, "jo 0x446afb0", "lookup: a row whose +0x378 word is i64::MIN is skipped"),
        (0x446AFD2, "cmp qword ptr [rax + 0x10], r14", "lookup: name length must be equal"),
        (0x446AFE2, "call qword ptr [rip + 0x2074a10]", "lookup: then bcmp (GOT 0x64df9f8)"),
        (0x446B011, "mov cx, 0x156", "lookup: no row has the name -> 0x156"),
        # closures forward the reader result
        (0x2A46FA1, "call 0x297bb50", "clearinghouseState closure, reader call 1"),
        (0x2A47368, "call 0x297bb50", "clearinghouseState closure, reader call 2"),
        (0x2A472B8, "movaps xmmword ptr [rbx], xmm0", "closure stores the result words at its output"),
        (0x29CDE4B, "call 0x2a46df0", "wrapper calls the closure with its own output"),
        (0x29CE5EC, "call 0x2a46df0", "wrapper, second call site"),
        (0x2A4B744, "call 0x297acc0", "subAccounts closure"),
        (0x2A544B4, "call 0x297b760", "meta closure (unconditional)"),
        # service 0x29738e0: poll result of each arm
        (0x29740BF, "jne 0x2974dbc", "clearinghouseState arm: ready"),
        (0x2974E30, "test r12b, 1", "clearinghouseState arm: Err discriminant"),
        (0x2974E76, "jmp 0x29754ea", "clearinghouseState arm: error join"),
        (0x2974C16, "jne 0x29754bf", "meta arm: tag != 0x1a2 -> error join"),
        (0x297471F, "jne 0x29754bf", "subAccounts arm: tag != 0x1a2 -> error join"),
        (0x29754F8, "mov r13d, 0x39", "service output tag 0x39 = error"),
        (0x2975C0C, "mov qword ptr [r14], r13", "tag stored at the service output"),
        # handler 0x2e3ed10
        (0x2E403EE, "cmp r12d, 0x39", "handler: service error"),
        (0x2E403F4, "mov eax, 1", "handler: error flag"),
        (0x2E404CB, "call qword ptr [rip + 0x36a845f]", "handler: otherwise selector 0x2f00c30 (GOT 0x64e8930)"),
        (0x2E4072B, "mov qword ptr [rsp + 0xec8], 4", "handler: error reply, tag 4"),
        (0x2E40827, "cmp r13, 4", "handler: status from the reply tag"),
        (0x2E4082B, "mov eax, 0x1f4", "status 500"),
        (0x2E40830, "mov ebp, 0xc8", "status 200"),
        (0x2E40835, "cmove ebp, eax", "500 exactly for tag 4"),
        (0x2E40B0E, "mov edx, ebp", "status argument"),
        (0x2E40B10, "call 0x2b92590", "reply conversion"),
        # reply conversion 0x2b92590
        (0x2B925A9, "cmp eax, 4", "tag 4"),
        (0x2B925B1, "xor esi, esi", ""),
        (0x2B925B3, "call 0x2e4a270", "JSON response of a unit value"),
        (0x2B925B8, "mov word ptr [rbx + 0x68], bp", "status from the handler"),
        (0x2E4A2C4, "lea r14, [rip - 0x29f0383]", "the 4 bytes 'null' at 0x459f48"),
    ]
    for va, text, note in rows:
        got, raw = ins(va)
        require(got == text, f"{va:#x}: {got!r} != {text!r}")
        lines.append(f"{va:#x} {raw} {got} ; {note}")
    for va, want in [(0x459F48, b"null"), (0x453040, b"application/json"), (0x61808C, b"text/plain; charset=utf-8")]:
        data = bytes(img.blob[img.offset(va):img.offset(va) + len(want)])
        require(data == want, f"literal {va:#x}")
        lines.append(f"{va:#x} literal {data.decode()!r}")
    for va in (META, CLEARINGHOUSE, SUBACCOUNTS, LOOKUP, RESPOND, JSON_NULL, 0x2A46DF0, 0x29CDDC0,
               0x2A4B590, 0x2A54310, 0x29738E0, 0x2E3ED10):
        start, end = img.exact_fde(va)
        require(start == va, f"FDE {va:#x}")
        lines.append(f"FDE {start:#x}..{end:#x} ({end - start} B)")


EXPECT = {  # (kind, label) -> result; the row for Ok answers of meta / clearinghouseState
    "empty": ("Ok", "0"), "abc": ("Ok", "1"), "xyz": ("Ok", "2"), "prefix ab": ("Err 0x156", "-"),
    "longer abcd": ("Err 0x156", "-"), "case ABC": ("Err 0x156", "-"), "unknown": ("Err 0x156", "-"),
    "100 bytes": ("Err 0x156", "-"), "101 bytes": ("Err 0x158", "-"),
}

CONTROLS = [  # (label, patches): each must change the recorded vectors or fail the run
    ("meta bound 0x65 -> 0x66", {0x297B77E: 0x66}),
    ("clearinghouseState bound 0x65 -> 0x66", {0x297BB71: 0x66}),
    ("subAccounts bound 0x64 -> 0x65", {0x297ACFE: 0x65}),
    ("lookup jo -> jno (skip rule inverted)", {0x446AFC8: 0x71}),
    ("lookup length compare jne -> je", {0x446AFD6: 0x74}),
    ("lookup bcmp result jne -> je", {0x446AFEA: 0x74}),
]
RESPOND_CONTROLS = [
    ("reply conversion: tag 4 compare -> 5", {0x2B925AB: 0x05}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# static anchors"]
    anchors(img, lines)
    lines.append("# registry rows: " + ", ".join("niche" if n is None else n.decode() for n in REG))
    vec = vectors(img)
    for kind, label, _name, result, row in vec:
        want = EXPECT[label]
        if kind == "subAccounts" and want[0] == "Ok":
            want = ("Ok", "-")
        if result.startswith("Err 0x158"):
            result_key = "Err 0x158"
        else:
            result_key = result
        require((result_key, row) == want, f"{kind} {label}: {result} row {row}")
        lines.append(f"reader {kind:18} {label:12} -> {result} row {row}")
    rows = ["kind\tcase\tdex\tresult\trow"] + [f"{k}\t{lbl}\t{n}\t{r}\t{w}" for k, lbl, n, r, w in vec]
    (HERE / "vectors.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    status, key, hv, body = respond(img, 4, 500)
    lines.append(f"respond tag 4 status 500 -> status {status} header {key} (Content-Type, as the 200 replies) {hv!r} body {body!r}")
    require((status, key, hv, body) == (500, "0/29", "application/json", "null"), "error reply")
    status, key, hv, body = respond(img, 4, 200)
    lines.append(f"respond tag 4 status 200 (control) -> status {status} value {hv!r} body {body!r}")
    require((status, hv, body) == (200, "application/json", "null"), "status comes from the handler")

    lines.append("# mutation controls")
    for label, patches in CONTROLS:
        try:
            changed = vectors(img, patches) != vec
            how = "vectors differ" if changed else "UNCHANGED"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    for label, patches in RESPOND_CONTROLS:
        try:
            got = respond(img, 4, 500, patches)
            changed = got[3] != "null" or got[0] != 500
            how = f"body {got[3]!r}"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
