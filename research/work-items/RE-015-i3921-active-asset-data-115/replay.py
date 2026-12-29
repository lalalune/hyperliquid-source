#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: the #115 activeAssetData reply (arm 13 of 0x2f00c30, writer 0x2f13e00).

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
for va in [0x2f00c30, 0x2eff4f0, 0x2f13e00, 0x2ec45d0, 0x2ec25a0, 0x2ec2ac0, 0x2f061b0,
           0x2ebdee0, 0x2ebfd30]:
    start, end = image.exact_fde(va)
    require(start == va, f"FDE start {va:#x}")
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# arm 13 of the selector table 0x642598 copies the 0x68-byte payload at reply +8")
off = image.offset(R.TABLE + 4 * 13)
arm = (R.TABLE + struct.unpack_from("<i", image.blob, off)[0]) & X.MASK[8]
require(arm == 0x2F011D5, f"arm 13 {arm:#x}")
lines.append(f"arm 13 -> {arm:#x}")
anchor(0x2f011d5, "mov rax, qword ptr [r14 + 0x68]", "last payload word")
anchor(0x2f0121f, "call 0x2eff4f0", "activeAssetData reply constructor")
anchor(0x2eff541, "call 0x2f13e00", "body writer")
lines.append("# writer 0x2f13e00: key, payload offset")
for va, text, note in [
    (0x2f13e37, "lea rcx, [rbx + 0x50]", "user [u8; 20] at +0x50"),
    (0x2f13e4c, "call 0x2ec45d0", "address field"),
    (0x2f13e76, "mov rcx, rbx", "coin String at +0"),
    (0x2f13e79, "call 0x2ec25a0", "string field"),
    (0x2f13e92, "lea rcx, [rbx + 0x18]", "leverage at +0x18"),
    (0x2f13ea7, "call 0x2ec2ac0", "leverage field (0x2f061b0)"),
    (0x2f13ec0, "lea rcx, [rbx + 0x28]", "maxTradeSzs (f64, f64) at +0x28"),
    (0x2f13ed0, "mov edx, 0xb", "key length"),
    (0x2f13ed5, "call 0x2ebdee0", "pair field"),
    (0x2f13eea, "lea rcx, [rbx + 0x38]", "availableToTrade (f64, f64) at +0x38"),
    (0x2f13efa, "mov edx, 0x10", "key length"),
    (0x2f13eff, "call 0x2ebdee0", "pair field"),
    (0x2f13f10, "add rbx, 0x48", "markPx f64 at +0x48"),
    (0x2f13f28, "call 0x2ebfd30", "f64 field"),
]:
    anchor(va, text, note)
for va, text in [(0x459FA4, b"user"), (0x459EC0, b"coin"), (0x458F18, b"leverage"),
                 (0x644263, b"maxTradeSzs"), (0x452E70, b"availableToTrade"), (0x64426E, b"markPx")]:
    literal(va, text)

# ---------------------------------------------------------------- interpreted replies

ARM = 13
SIZE = 0x68


def string_bytes(b, text):
    if not text:
        return struct.pack("<3Q", 0, 1, 0)
    p = b.heap.take(len(text))
    b.m.memory.put_bytes(p, text)
    return struct.pack("<3Q", len(text), p, len(text))


def payload(b, case):
    coin, (iso, value, raw), max_trade, available, mark, user = case
    out = string_bytes(b, coin)
    out += struct.pack("<B3xId", 1 if iso else 0, value, raw if iso else 0.0)
    out += struct.pack("<5d", *max_trade, *available, mark) + user + bytes(4)
    require(len(out) == SIZE, "payload size")
    return out


def run(case, patches=None):
    m, heap = R.machine(image, patches)
    b = R.Builder(m, heap)
    m.memory.put_bytes(R.REPLY, b"\0" * 0x100)
    m.memory.put_bytes(R.REPLY + 8, payload(b, case))
    m.memory.write(R.REPLY, 8, ARM + 2)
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


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


ESC = b'q"b\\s/ \x08\x0c\n\r\t\x01\x1f\x7f \xc3\xa9\xe2\x82\xac'
A = bytes.fromhex("5ac99df645f3414876c816caa18b2d234024b487")
B = bytes.fromhex("000a1b2cff000a1b2cff000a1b2cff000a1b2cff")
CASES = [
    ("default", (b"BTC", (False, 1, 0.0), (0.0, 0.0), (0.0, 0.0), 0.0, bytes(20))),
    ("cross", (b"ETH", (False, 20, 0.0), (12.5, 3.25), (1000.5, 250.25), 2500.25, A)),
    ("isolated", (b"xyz:PURR", (True, 5, -1234.5), (0.001, 1e21), (-0.0, -4e-11), 0.0004882812, B)),
    ("edges", (ESC, (True, 4294967295, 2.0 ** 70), (5e-11, -6e-11), (999.99999999999, 2.0 ** -11),
               1.23456789016, bytes([0xFF] * 20))),
    ("empty-coin", (b"", (False, 0, 0.0), (123456.78, 0.1), (7.0, 1e-10), -0.0, bytes(range(0x80, 0x94)))),
    ("nonfinite", (b"@1", (True, 3, float("nan")), (float("inf"), -float("inf")), (float("nan"), 1.0),
                   float("inf"), A)),
]


def hexf(v):
    return f"{f64(v):016x}"


replies = []
for label, case in CASES:
    coin, (iso, value, raw), max_trade, available, mark, user = case
    body = run(case)
    replies.append("\t".join([label, coin.hex() or "-", "isolated" if iso else "cross", str(value),
                              hexf(raw), " ".join(hexf(v) for v in max_trade),
                              " ".join(hexf(v) for v in available), hexf(mark), user.hex(), body]))
lines.append(f"# interpreted: {len(replies)} activeAssetData replies (arm 13)")
lines.append(replies[1].rsplit("\t", 1)[1])

mutants = [
    (0x2F13E3A, 0x50, 0x48),  # user offset
    (0x2F13E95, 0x18, 0x20),  # leverage offset
    (0x2F13EC3, 0x28, 0x30),  # maxTradeSzs offset
    (0x2F13EED, 0x38, 0x30),  # availableToTrade offset
    (0x2F13F13, 0x48, 0x40),  # markPx offset
    (0x2F13ED1, 0x0B, 0x0A),  # "maxTradeSzs" length
    (0x2F13EFB, 0x10, 0x0F),  # "availableToTrade" length
]
for va, old, new in mutants:
    require(image.blob[image.offset(va)] == old, f"mutant byte {va:#x}")
    killed = False
    for (label, case), want in zip(CASES, replies):
        try:
            got = run(case, {va: new})
        except (X.Halt, SystemExit, UnicodeDecodeError, R.Fail, X.EvidenceError, X.Panicked):
            got = None
        if got != want.rsplit("\t", 1)[1]:
            killed = True
            break
    require(killed, f"mutant {va:#x} survived")
    lines.append(f"mutant {va:#x} {old:#04x}->{new:#04x} rejected")

(HERE / "replies.tsv").write_text(
    "case\tcoin_hex\tleverage\tvalue\traw_usd\tmax_trade_szs\tavailable_to_trade\tmark_px\tuser\treply\n"
    + "\n".join(replies) + "\n", encoding="utf-8")
print("\n".join(lines))
