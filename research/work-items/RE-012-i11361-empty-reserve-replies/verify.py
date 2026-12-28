#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the three borrow-lend /info replies when no reserve exists.

The pinned ELF is read as data and never executed. Two parts:

1. Census. The reserve upsert 0x36a1330 holds the only call of the vacant-entry insert and is
   reached from exactly the three VoteGlobal bodies. The other path into the map is the driver
   0x3ce15b0, which stores a record that its caller supplies.
2. Replies. The closures of borrowLendUserState (0x2a47db0), borrowLendReserveState (0x2a40cc0)
   and allBorrowLendReserveStates (0x2a3c600) run whole on interpreted state with empty reserve
   and user maps, then the reply selector 0x2f00c30. A refused reserve query takes the service's
   error join (0x297452f -> 0x2975650 -> 0x29754f8, tag 0x39), whose anchors are decoded; the
   handler's error reply is run with the code of RE-015-i3921-dex-refusal-115.

Prints observations.txt and writes vectors.tsv.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "refused_writers", HERE.parent / "RE-012-i11361-refused-writer-replies" / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
spec = importlib.util.spec_from_file_location(
    "dex_refusal_115", HERE.parent / "RE-015-i3921-dex-refusal-115" / "replay.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
X, T, R, H, EXCH, require = V.X, V.T, V.R, V.H, V.EXCH, V.require

USER_STATE, RESERVE, ALL = 0x2A47DB0, 0x2A40CC0, 0x2A3C600
OUT = H + 0x48000
OK = 0x1A2
T.XADD = (0x2A481E8 - 1, 0x2A411DF - 1, 0x2A3C97F - 1)     # untimed read-lock releases
V.CENSUS = [
    ("reserve upsert 0x36a1330: VoteGlobal body and its two copies", "slot", 0x64E6C08, 0x36A1330,
     [0x28D7D04, 0x5396DAC, 0x53A1BCC]),
    ("reserve upsert: no direct call", "call", 0x36A1330, None, []),
    ("reserve entry search 0x3cc6ac0: the upsert and the write-back driver 0x3ce15b0", "call", 0x3CC6AC0, None,
     [0x36A135A, 0x3CE15C7]),
    ("vacant-entry insert 0x3f1a150, only in the upsert", "call", 0x3F1A150, None, [0x36A1B67]),
    ("tree insert 0x370e210: under the driver and the vacant-entry insert", "call", 0x370E210, None,
     [0x3CE1628, 0x3F1A186]),
    ("write-back driver 0x3ce15b0: stores a complete record from its caller", "call", 0x3CE15B0, None,
     [0x2A89795, 0x2C653EC, 0x2C655AC, 0x369A411, 0x369B693, 0x3F10BC9, 0x55A0A75, 0x55A1575, 0x55E44EC, 0x55E46AC]),
]
ANCHORS = [
    (0x2A40CC0, 0x2A40DE8, "cmp r13, qword ptr [r15 + 0xb8]", "token at or above the token count: error 0xfa"),
    (0x2A40CC0, 0x2A414CC, "mov rsi, qword ptr [r15 + 0x6d0]", "reserve map, exchange +0x6c8"),
    (0x2A40CC0, 0x2A415C4, "mov word ptr [rsp + 0x20], 0xf1", "no reserve: error 0xf1, subtype 0"),
    (0x29738E0, 0x2974528, "cmp r13d, 0x1a2", "service: only tag 0x1a2 is a reply"),
    (0x29738E0, 0x297452F, "jne 0x2975650", "service: any other tag is an error"),
    (0x29738E0, 0x2975675, "jmp 0x29754e4", "service: error join"),
    (0x29738E0, 0x29754F8, "mov r13d, 0x39", "service: error reply tag (selector index 55)"),
    (0x29738E0, 0x297453F, "mov r13d, 0x2a", "service: borrowLendReserveState reply tag (index 40)"),
    (0x29738E0, 0x2974629, "mov r13d, 0x29", "service: borrowLendUserState reply tag (index 39)"),
    (0x29738E0, 0x297469C, "mov r13d, 0x2b", "service: allBorrowLendReserveStates reply tag (index 41)"),
]


def census(img, lines):
    scan, rel = V.Scan(img), img.relative()
    for label, kind, target, body, want in V.CENSUS:
        if kind == "slot":
            require(rel.get(target) == body, f"GOT {target:#x}")
        got = scan.refs(target)
        require([g[0] for g in got] == want, f"{label}: {[hex(g[0]) for g in got]}")
        lines.append(f"{label}: {len(got)} call sites")
        lines += [f"  {va:#x} in FDE {f[0]:#x}..{f[1]:#x}" for va, _, f in got]
    for fn, va, want, note in ANCHORS:
        i = scan.code(img.exact_fde(fn)).get(va)
        got = f"{i[2]} {i[3]}" if i else None
        require(got == want, f"{va:#x}: {got!r} != {want!r}")
        lines.append(f"{va:#x} {got} ; {note}")


ROW, ROW_BUILDER = 0x64FB8B0, 0x3714110               # lazy default borrow-lend user row, Once at +0x38


def lazy_row(run, img):
    """Give the run a writable copy of the static row; std's Once and 0x3714110 fill it."""
    off = img.offset(ROW)
    window = bytearray(img.blob[off:off + 0x40])
    require(img.relative().get(ROW) == ROW_BUILDER, "constructor of the default row")
    window[:8] = ROW_BUILDER.to_bytes(8, "little")
    locate = run.m.memory.locate

    def with_row(addr, count):
        return (window, addr - ROW) if ROW <= addr and addr + count <= ROW + 0x40 else locate(addr, count)

    run.m.memory.locate = with_row
    return window


def setup(img, form, tokens, patches):
    run = V.Run(img, patches)
    mem = run.m.memory
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.put_bytes(EXCH, b"\0" * 0x4D00)
    mem.write(T.STATE + 0xB00, 8, EXCH)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.write(EXCH + 0xB8, 8, tokens)
    # Reserve map +0x6c8 (L1Map): a tree without a root {i64::MIN, 0, ..}, or an empty deque.
    words = (T.I64_MIN, 0, 0, 0) if form == "tree" else (0, 8, 0, 0)
    mem.put_bytes(EXCH + 0x6C8, struct.pack("<4Q", *words))
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(OUT, b"\0" * 0x80)
    return run


def done(run):
    require(run.read(T.STATE + 0x6A8) == 0, "read lock released")
    require(not run.recorded, "no lag sample")


def vectors(img, patches=None):
    out = []
    status, _, content_type, body = D.respond(img, 4, 500)
    require(content_type == "application/json", "error reply content type")
    for form in ("tree", "deque"):
        for tokens, token in ((2, 0), (2, 1), (2, 2), (2, (1 << 64) - 1), (0, 0)):
            run = setup(img, form, tokens, patches)
            mem = run.m.memory
            mem.put_bytes(T.ARGS, struct.pack("<3Q", T.STATE, T.LABEL, token))
            run.m.run(RESERVE, {X.RDI: OUT, X.RSI: T.ARGS})
            done(run)
            tag = mem.read(OUT, 2)
            require(tag != OK, "a reserve was found")
            note = f"Err {tag:#x}" + (f" subtype {mem.read(OUT + 2, 1)}" if tag == 0xF1 else f" token={mem.read(OUT + 8, 8)}")
            out.append(("borrowLendReserveState", form, f"token {token} of {tokens}", note, status, body))
        run = setup(img, form, 2, patches)
        run.m.run(ALL, {X.RDI: OUT, X.RSI: T.STATE, X.RDX: T.LABEL})
        done(run)
        out.append(("allBorrowLendReserveStates", form, "-", "Ok", *V.reply(run, 0x2B, run.m.memory.bytes_at(OUT, 0x20))))
        run = setup(img, form, 2, patches)
        mem = run.m.memory
        # User map, exchange +0x670 +0x88: no row, in the same form.
        mem.put_bytes(EXCH + 0x6F8, mem.bytes_at(EXCH + 0x6C8, 32))
        window = lazy_row(run, img)
        mem.put_bytes(T.ARGS, struct.pack("<2Q", T.STATE, T.LABEL) + V.USER)
        run.m.run(USER_STATE, {X.RDI: OUT, X.RSI: T.ARGS})
        done(run)
        require(window[0x38:0x3C] == b"\0" * 4, "Once complete")
        out.append(("borrowLendUserState", form, "no row", "Ok", *V.reply(run, 0x29, run.m.memory.bytes_at(OUT, 0x38))))
    return out


CONTROLS = [
    ("token bound jae -> jb", {0x2A40DEF: 0x72}),
    ("reserve map +0x6d0 -> +0xb8, not empty (reserve)", {0x2A414CF: 0xB8, 0x2A414D0: 0x00}),
    ("ring length +0x6e0 -> +0xb8 (all)", {0x2A3C84B: 0xB8, 0x2A3C84C: 0x00}),
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# writers and service anchors"]
    census(img, lines)
    vec = vectors(img)
    rows = ["\t".join(str(c) for c in v) for v in vec]
    head = "request\treserve_map\tinput\tresult\tstatus\tbody"
    lines += ["# replies", *rows]
    lines.append("# controls")
    for label, patches in CONTROLS:
        try:
            changed, how = vectors(img, patches) != vec, "vectors differ"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    (HERE / "vectors.tsv").write_text("\n".join([head, *rows]) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
