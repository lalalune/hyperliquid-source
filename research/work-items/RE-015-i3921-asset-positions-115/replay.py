#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: the assetPositions of the #115 clearinghouseState reply (arm 8 of 0x2f00c30).

Static reading of the pinned ELF plus the shared offline interpreter; the target is never
executed. The reply selector 0x2f00c30 is run through tools/x86_115.py with the machine and
allocator of RE-015-i3921-info-reply-bytes-115 (every function below the selector runs from
#115 bytes; only jemalloc malloc/realloc/sdallocx and libc mem* are served, and every payload
block must be freed with its exact size). Arm 8 is run on clearinghouse values whose
assetPositions Vec holds 144-byte position rows (writer 0x2ec8ab0 -> 0x2ee20a0 -> 0x2ec9e60
-> 0x2f06b30).

Writes observations.txt (anchors, run summary, controls) and positions.tsv / replies.tsv.
"""
import importlib.util
import math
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

image = X.load_image()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
lines = [f"Linux x86-64 node #115 {X.SHA256}"]


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def ins_at(va):
    off = image.offset(va)
    return next(cs.disasm(image.blob[off:off + 16], va))


def anchor(va, text, note):
    ins = ins_at(va)
    got = f"{ins.mnemonic} {ins.op_str}".strip()
    require(got == text, f"{va:#x}: {got!r} != {text!r}")
    lines.append(f"{va:#x} {ins.bytes.hex()} {got} ; {note}")


def literal(va, want):
    data = bytes(image.blob[image.offset(va):image.offset(va) + len(want)])
    require(data == want, f"literal {va:#x}")
    lines.append(f"{va:#x} literal {data.decode()!r}")


lines.append("# FDE extents")
for va in [0x2efa180, 0x2f13fb0, 0x2ec8ab0, 0x2ee20a0, 0x2ec9e60, 0x2f06b30, 0x2ec4170,
           0x2f061b0, 0x2f071e0, 0x2f070e0, 0x2f182e0]:
    start, end = image.exact_fde(va)
    require(start == va, f"FDE start {va:#x}")
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# sequence writer 0x2ec8ab0: 144-byte rows, each through 0x2ee20a0, no filter")
anchor(0x2ec8b7d, "test r12, r12", "empty Vec: write []")
anchor(0x2ec8b8c, "call 0x2ee20a0", "first row")
anchor(0x2ec8b9a, "shl r12, 4", "len * 16")
anchor(0x2ec8b9e, "lea r12, [r12 + r12*8]", "* 9 = len * 0x90")
anchor(0x2ec8ba2, "add r14, 0x90", "next row")
anchor(0x2ec8bd6, "call 0x2ee20a0", "later rows")
lines.append("# row 0x2ee20a0: {\"type\":\"oneWay\",\"position\":<row at +0>}")
anchor(0x2ee20d7, "lea rsi, [rip - 0x2a87f9a]", "key 0x45a144")
anchor(0x2ee2100, "lea rsi, [rip - 0x2a88897]", "key 0x459870")
anchor(0x2ee210c, "mov edx, 8", "key length")
anchor(0x2ee2111, "mov rcx, rbx", "the position is the row itself")
anchor(0x2ee2114, "call 0x2ec9e60", "position entry")
literal(0x45A144, b"type")
literal(0x459870, b"position")
lines.append("# position writer 0x2f06b30: key, row offset")
for va, text, note in [
    (0x2f06b67, "lea rcx, [rbx + 0x20]", "coin String at +0x20"),
    (0x2f06b7c, "call 0x2ec25a0", "string field"),
    (0x2f06b95, "lea rcx, [rbx + 0x48]", "szi f64 at +0x48"),
    (0x2f06bc3, "lea rcx, [rbx + 0x38]", "leverage at +0x38"),
    (0x2f06bd8, "call 0x2ec2ac0", "leverage field (0x2f061b0)"),
    (0x2f06c02, "mov rcx, rbx", "entryPx Option<f64> at +0"),
    (0x2f06c05, "call 0x2ec4170", "Option<f64> field"),
    (0x2f06c1e, "lea rcx, [rbx + 0x50]", "positionValue at +0x50"),
    (0x2f06c4c, "lea rcx, [rbx + 0x58]", "unrealizedPnl at +0x58"),
    (0x2f06c7a, "lea rcx, [rbx + 0x60]", "returnOnEquity at +0x60"),
    (0x2f06ca8, "lea rcx, [rbx + 0x10]", "liquidationPx Option<f64> at +0x10"),
    (0x2f06cd2, "lea rcx, [rbx + 0x68]", "marginUsed at +0x68"),
    (0x2f06cf1, "lea rsi, [rbx + 0x88]", "maxLeverage byte at +0x88"),
    (0x2f06d07, "add rbx, 0x70", "cumFunding at +0x70"),
    (0x2f06d13, "call 0x2f070e0", "cumFunding field"),
    (0x2ec4216, "cmp byte ptr [rbx], 0", "Option tag: zero byte writes null"),
    (0x2ec421b, "add rbx, 8", "value at +8"),
    (0x2f061bf, "cmp byte ptr [rdi], 0", "leverage tag: zero byte is cross"),
    (0x2f061bb, "lea rbx, [rdi + 4]", "leverage value u32 at +4"),
    (0x2f071e0, "cmp byte ptr [rdi], 0", "maxLeverage entry state"),
    (0x2f071f4, "jmp 0x2ec0710", "u8 field writer"),
]:
    anchor(va, text, note)
for va, text in [(0x459EC0, b"coin"), (0x643477, b"szi"), (0x458F18, b"leverage"),
                 (0x64347A, b"entryPx"), (0x643481, b"positionValue"), (0x64348E, b"unrealizedPnl"),
                 (0x64349B, b"returnOnEquity"), (0x6434A9, b"liquidationPx"),
                 (0x6434B6, b"marginUsed"), (0x6434C0, b"maxLeverage")]:
    literal(va, text)

# ---------------------------------------------------------------- interpreted replies

ARM8 = 0x2EFA180
POS = 0x90
NO = None


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def string_bytes(b, text):
    if not text:
        return struct.pack("<3Q", 0, 1, 0)
    p = b.heap.take(len(text))
    b.m.memory.put_bytes(p, text)
    return struct.pack("<3Q", len(text), p, len(text))


def option(v):
    return struct.pack("<Qd", 0, 0.0) if v is None else struct.pack("<Qd", 1, v)


def position(b, p):
    """144 bytes. p = (coin, szi, (isolated, value, raw_usd), entry, position_value,
    unrealized_pnl, roe, liquidation, margin_used, max_leverage, (all, open, change))."""
    coin, szi, lev, entry, pv, upnl, roe, liq, margin, max_lev, funding = p
    iso, value, raw = lev
    row = option(entry) + option(liq) + string_bytes(b, coin)
    row += struct.pack("<B3xId", 1 if iso else 0, value, raw if iso else 0.0)
    row += struct.pack("<6d", szi, pv, upnl, roe, margin, *funding[:1])
    row += struct.pack("<2d", *funding[1:]) + struct.pack("<B7x", max_lev)
    require(len(row) == POS, "position size")
    return row


def clearinghouse(b, ch):
    floats, positions, time = ch
    require(len(floats) == 10, "ten amounts")
    rows = [position(b, p) for p in positions]
    if rows:
        ptr = b.heap.take(POS * len(rows))
        for i, row in enumerate(rows):
            b.m.memory.put_bytes(ptr + i * POS, row)
        vec = struct.pack("<3Q", len(rows), ptr, len(rows))
    else:
        vec = struct.pack("<3Q", 0, 8, 0)
    return vec + struct.pack("<10d", *floats) + struct.pack("<Q", time)


def run(ch, patches=None):
    m, heap = R.machine(image, patches)
    b = R.Builder(m, heap)
    m.memory.put_bytes(R.REPLY, b"\0" * 0x100)
    m.memory.put_bytes(R.REPLY + 8, clearinghouse(b, ch))
    m.memory.write(R.REPLY, 8, 8 + 2)
    blocks = dict(heap.live)
    rax = m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    require(rax == R.OUT, "selector result")
    require(all(a not in heap.live for a in blocks), "payload blocks still live")
    rd = lambda o: m.memory.read(R.OUT + o, 8)  # noqa: E731
    require(m.memory.read(R.OUT + R.STATUS, 2) == 200, "status 200")
    body_ptr = rd(R.BODY_PTR)
    expected_live = {body_ptr: m.memory.read(rd(R.BODY_DATA) + 8, 8), rd(R.BODY_DATA): 24,
                     rd(R.HDR_ENTRIES_PTR): rd(R.HDR_ENTRIES_CAP) * 0x68,
                     rd(R.HDR_INDICES_PTR): rd(R.HDR_INDICES_LEN) * 4}
    require(heap.live == expected_live, "live blocks after the reply")
    return m.memory.bytes_at(body_ptr, rd(R.BODY_LEN)).decode()


ESC = b'q"b\\s/ \x08\x0c\n\r\t\x01\x1f\x7f \xc3\xa9\xe2\x82\xac'
CROSS = lambda v: (False, v, 0.0)  # noqa: E731
ISO = lambda v, raw: (True, v, raw)  # noqa: E731
P_BTC = (b"BTC", 0.5, CROSS(20), 60000.0, 31000.0, 1000.0, 0.6666666667, 48123.45, 1550.0, 40,
         (-12.5, 3.25, 0.0))
P_ETH = (b"ETH", -2.0, ISO(5, -1234.5), 2500.25, 5100.0, -99.5, -0.0975, 3100.0, 1020.0, 25,
         (0.0, -0.00000000004, 1e-10))
P_ESC = (ESC, 1e21, ISO(4294967295, 2.0 ** 70), NO, 123456.78, -6e-11, 999.99999999999, NO,
         0.0004882812, 255, (5e-11, -0.0, -1.23456789016))
P_ZERO_LEV = (b"", -0.001, CROSS(0), 0.1, 0.0001, -0.0, 0.0, 0.05, 1.23456789016, 0,
              (1e21, 2.0 ** -11, -999.99999999999))
P_NONFINITE = (b"xyz:PURR", 7.0, CROSS(1), math.inf, -math.inf, math.nan, 0.5, -math.inf, 2.0,
               1, (math.nan, math.inf, -math.inf))
P_FLAT = (b"SOL", 0.0, ISO(3, 0.0), NO, 0.0, 0.0, 0.0, NO, 0.0, 10, (0.0, 0.0, 0.0))
F1 = [1000.5, 250.25, 1000.5, 12.0, 750.0, 0.0, 750.0, 0.0, 1.5, 999.99999999999]
F2 = [-0.0, 123456.78, -6e-11, 2.0 ** 70, 1e21, 5e-11, 0.0004882812, -1.23456789016, 0.1, 7.0]
CASES = [
    ("empty", (F1, [], 1710000000000)),
    ("cross", (F1, [P_BTC], 1710000000000)),
    ("isolated", (F2, [P_ETH], 0)),
    ("mixed", (F1, [P_BTC, P_ETH], 2 ** 64 - 1)),
    ("edges", (F2, [P_ESC, P_ZERO_LEV], 1)),
    ("nonfinite", (F1, [P_NONFINITE], 1710000000001)),
    ("four", (F2, [P_ETH, P_ZERO_LEV, P_BTC, P_ESC], 1700000000123)),
    ("flat", (F1, [P_BTC, P_FLAT, P_ETH], 5)),
    ("flat-dropped", (F1, [P_BTC, P_ETH], 5)),
]


def hexf(v):
    return f"{f64(v):016x}"


def opt(v):
    return "-" if v is None else hexf(v)


def generate():
    replies, rows = [], []
    for label, ch in CASES:
        floats, positions, time = ch
        body = run(ch)
        replies.append(f"{label}\t{' '.join(hexf(v) for v in floats)}\t{time}\t{len(positions)}\t{body}")
        for i, p in enumerate(positions):
            coin, szi, (iso, value, raw), entry, pv, upnl, roe, liq, margin, max_lev, funding = p
            rows.append("\t".join([label, str(i), coin.hex() or "-", hexf(szi),
                                   ("isolated" if iso else "cross"), str(value), hexf(raw),
                                   opt(entry), hexf(pv), hexf(upnl), hexf(roe), opt(liq),
                                   hexf(margin), str(max_lev)] + [hexf(v) for v in funding]))
    return replies, rows


replies, rows = generate()
by_label = {r.split("\t", 1)[0]: r.rsplit("\t", 1)[1] for r in replies}
require('"szi":"0.0"' in by_label["flat"], "the writer keeps a flat row")
require(by_label["flat"] != by_label["flat-dropped"], "flat row changes the reply")
lines.append(f"# interpreted: {len(replies)} clearinghouseState replies (arm 8), {len(rows)} position rows")
lines.append("# the sequence writer writes every row it is given: a szi 0.0 row is written (case flat)")
lines.append(by_label["mixed"])

# Corruption controls: a patched byte of the position path must change some reply.
mutants = [
    (0x2EC8BA5, 0x90, 0x88),  # row stride 0x90 -> 0x88
    (0x2F06B6A, 0x20, 0x28),  # coin String offset
    (0x2F06B98, 0x48, 0x50),  # szi offset
    (0x2F06BC6, 0x38, 0x40),  # leverage offset
    (0x2F06C21, 0x50, 0x58),  # positionValue offset
    (0x2F06C4F, 0x58, 0x50),  # unrealizedPnl offset
    (0x2F06C7D, 0x60, 0x68),  # returnOnEquity offset
    (0x2F06CAB, 0x10, 0x00),  # liquidationPx offset
    (0x2F06CD5, 0x68, 0x60),  # marginUsed offset
    (0x2F06CF4, 0x88, 0x80),  # maxLeverage offset
    (0x2F06D0A, 0x70, 0x78),  # cumFunding offset
    (0x2F061BE, 0x04, 0x08),  # leverage value offset
    (0x2EC4218, 0x00, 0x01),  # Option tag compared with 1
]
for va, old, new in mutants:
    require(image.blob[image.offset(va)] == old, f"mutant byte {va:#x}")
    killed = False
    for (label, ch), want in zip(CASES, replies):
        try:
            got = run(ch, {va: new})
        except (X.Halt, SystemExit, UnicodeDecodeError, R.Fail, X.EvidenceError, X.Panicked):
            got = None
        if got != want.rsplit("\t", 1)[1]:
            killed = True
            break
    require(killed, f"mutant {va:#x} survived")
    lines.append(f"mutant {va:#x} {old:#04x}->{new:#04x} rejected")

(HERE / "replies.tsv").write_text("case\tfloats\ttime\tpositions\treply\n" + "\n".join(replies) + "\n", encoding="utf-8")
(HERE / "positions.tsv").write_text(
    "case\tindex\tcoin_hex\tszi\tleverage\tvalue\traw_usd\tentry_px\tposition_value\tunrealized_pnl"
    "\treturn_on_equity\tliquidation_px\tmargin_used\tmax_leverage\tall_time\tsince_open\tsince_change\n"
    + "\n".join(rows) + "\n", encoding="utf-8")
print("\n".join(lines))
