#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: subAccounts rows nest the clearinghouseState and spotClearinghouseState replies.

Static reading of the pinned ELF plus the shared offline interpreter. The target is never executed.
The reply selector 0x2f00c30 is run through tools/x86_115.py with the machine and allocator of
RE-015-i3921-info-reply-bytes-115 (every function below the selector runs from #115 bytes; only
jemalloc malloc/realloc/sdallocx and libc mem* are served, and every payload block must be freed
with its exact size). Arm 19 (subAccounts) is run on constructed rows, and arms 8
(clearinghouseState) and 9 (spotClearinghouseState) on the same nested values.

Writes observations.txt (anchors, run summary) and vectors.tsv / rows.tsv beside this file.
"""
import importlib.util
import json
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
rel = image.relative()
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
for va in [0x297acc0, 0x2cfa630, 0x297bb50, 0x2a3af70, 0x296a390, 0x2f135d0, 0x2f16000,
           0x2ec96e0, 0x2ebd2c0, 0x2efa180, 0x2efe550, 0x2ef6040]:
    start, end = image.exact_fde(va)
    require(start == va, f"FDE start {va:#x}")
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# reader 0x297acc0: context first, then the rows of state +0x47c8")
anchor(0x297acfb, "cmp rcx, 0x64", "context name longer than 100 bytes")
anchor(0x297ad01, "mov word ptr [rbx], 0x158", "tag 0x158")
anchor(0x297ad28, "lea rsi, [rdx + 0x1330]", "DEX registry")
anchor(0x297ad3a, "call qword ptr [rip + 0x3b6bd28]", "context selector, GOT 0x64e6a68")
require(rel.get(0x64E6A68) == 0x446AF70, "GOT 0x64e6a68 -> 0x446af70")
lines.append("reloc 0x64e6a68 -> 0x446af70 (context selector)")
anchor(0x297ad44, "cmp eax, 0x1a2", "selector success tag; other tags are the reply error")
anchor(0x297ad50, "lea rdi, [r15 + 0x47c8]", "sub-account rows of each owner")
anchor(0x297ad6d, "call 0x4716880", "row lookup")
anchor(0x297ad83, "shl rax, 6", "64-byte source rows")
anchor(0x297ada8, "call 0x234e4a0", "collect owned rows")

lines.append("# row constructor 0x2cfa630 (called by the collector)")
anchor(0x2cfa698, "mov dword ptr [rsp], 0", "scope {u32 0, state}")
anchor(0x2cfa6c5, "xor r8d, r8d", "no preselected account")
anchor(0x2cfa6c8, "call 0x2b91f90", "clearinghouseState of the sub-account")
anchor(0x2cfa6ea, "mov ecx, 1", "spot mode 1")
anchor(0x2cfa6ef, "call 0x296a390", "spot state of the sub-account")
anchor(0x2cfa716, "movups xmmword ptr [rbx + 0x130], xmm0", "subAccountUser at row +0x130")

lines.append("# clearinghouseState reader 0x297bb50 makes the same call")
anchor(0x297bbb0, "lea rsi, [rdx + 0x1330]", "DEX registry")
anchor(0x297bbc2, "call qword ptr [rip + 0x3b6aea0]", "context selector, GOT 0x64e6a68")
anchor(0x297bbde, "mov dword ptr [rsp + 0x20], 0", "scope {u32 0, state}")
anchor(0x297bbf2, "xor r8d, r8d", "no preselected account")
anchor(0x297bbf5, "call 0x2b91f90", "clearinghouseState")

lines.append("# spotClearinghouseState closure passes a byte as the mode; 0x296a390 uses it")
anchor(0x2a3af89, "movzx r15d, byte ptr [rsi + 0x10]", "mode byte of the closure")
anchor(0x2a3b0bc, "movzx ecx, r15b", "mode")
anchor(0x2a3b0d0, "call 0x296a390", "spot state")
anchor(0x296a3a1, "mov ebp, ecx", "keep the mode")
anchor(0x296a50a, "cmp eax, 4", "account class byte +0x3c of 0x2a8a600")
anchor(0x296a532, "test bpl, bpl", "mode set:")
anchor(0x296a535, "jne 0x296a68c", "skip the portfolio-margin path")
anchor(0x296a53d, "cmp dword ptr [rsp + 0xc], 3", "class below 3: plain path too")
anchor(0x296a561, "call 0x2c64870", "portfolio-margin path (class 3 and up, mode 0)")

lines.append("# row writer 0x2f135d0: keys, offsets and nested writers")
for va, text, note in [
    (0x2f13607, "lea rcx, [rbx + 0xa8]", "name at +0xa8"),
    (0x2f1360e, "lea rsi, [rip - 0x2ab950d]", "key 0x45a108"),
    (0x2f1361a, "mov edx, 4", "key length"),
    (0x2f13638, "lea rcx, [rbx + 0x130]", "subAccountUser at +0x130"),
    (0x2f1363f, "lea rsi, [rip - 0x28cf46a]", "key 0x6441dc"),
    (0x2f1364b, "mov edx, 0xe", "key length"),
    (0x2f13669, "lea rcx, [rbx + 0x144]", "master at +0x144"),
    (0x2f13670, "lea rsi, [rip - 0x28cf48d]", "key 0x6441ea"),
    (0x2f1367c, "mov edx, 6", "key length"),
    (0x2f13696, "lea rcx, [rbx + 0xc0]", "clearinghouse value at +0xc0"),
    (0x2f1369d, "lea rsi, [rip - 0x28cf523]", "key 0x644181"),
    (0x2f136a9, "mov edx, 0x12", "key length"),
    (0x2f136ae, "call 0x2ec96e0", "clearinghouseState entry"),
    (0x2f136bd, "mov rsi, rbx", "spot value at +0"),
    (0x2f136c0, "call 0x2f16000", "spotState entry"),
    (0x2ec979a, "jmp 0x2f13fb0", "entry value: the clearinghouseState writer"),
    (0x2f16008, "lea rsi, [rip - 0x28d1e5f]", "key 0x6441b0"),
    (0x2f1600f, "mov edx, 9", "key length"),
    (0x2f16014, "jmp 0x2ebd2c0", "spotState entry"),
    (0x2ebd37a, "jmp 0x2f0eb30", "entry value: the spot state writer"),
    (0x2efa1d1, "call 0x2f13fb0", "clearinghouseState reply (arm 8) uses the same writer"),
    (0x2efe5a1, "call 0x2f0eb30", "spotClearinghouseState reply (arm 9) uses the same writer"),
]:
    anchor(va, text, note)
literal(0x45A108, b"name")
literal(0x6441DC, b"subAccountUser")
literal(0x6441EA, b"master")
literal(0x644181, b"clearinghouseState")
literal(0x6441B0, b"spotState")

# ---------------------------------------------------------------- interpreted replies

ARMS = {19: 0x2EF6040, 8: 0x2EFA180, 9: 0x2EFE550}
NONE_VEC = 1 << 63      # capacity niche of Option<Vec<_>> (drop 0x2f02540 negates it)
NO_MAP = (1 << 63) + 1  # absent optional map (0x2f0ec38)
ROW, CH, SPOT, BALANCE = 0x158, 0x70, 0xA8, 0x80


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def string_bytes(b, text):
    if not text:
        return struct.pack("<3Q", 0, 1, 0)
    p = b.heap.take(len(text))
    b.m.memory.put_bytes(p, text)
    return struct.pack("<3Q", len(text), p, len(text))


def vec_bytes(b, rows, stride):
    if not rows:
        return struct.pack("<3Q", 0, 8, 0)
    p = b.heap.take(stride * len(rows))
    for i, row in enumerate(rows):
        require(len(row) == stride, "row size")
        b.m.memory.put_bytes(p + i * stride, row)
    return struct.pack("<3Q", len(rows), p, len(rows))


def clearinghouse(ch):
    """112 bytes: assetPositions Vec +0 (empty here), ten f64 from +0x18, time u64 +0x68."""
    floats, time = ch
    require(len(floats) == 10, "ten amounts")
    return struct.pack("<3Q", 0, 8, 0) + struct.pack("<10d", *floats) + struct.pack("<Q", time)


def spot(b, sp):
    """168 bytes: Option<f64> ratio +0, balances +0x10 (128-byte rows), evmEscrows +0x28,
    three optional maps +0x40/+0x60/+0x80, portfolioMarginEnabled +0xa0."""
    ratio, balances, enabled = sp
    rows = []
    for token, coin, total, hold, entry in balances:
        row = struct.pack("<2Q", 1, token) + bytes(0x40) + string_bytes(b, coin)
        row += struct.pack("<3d", total, hold, entry)
        rows.append(row)
    out = struct.pack("<2Q", *((1, f64(ratio)) if ratio is not None else (0, 0)))
    out += vec_bytes(b, rows, BALANCE) + struct.pack("<3Q", 0, 8, 0)
    for _ in range(3):
        out += struct.pack("<Q", NO_MAP) + bytes(24)
    out += bytes([enabled]) + bytes(7)
    require(len(out) == SPOT, "spot size")
    return out


def run(arm, build, patches=None):
    m, heap = R.machine(image, patches)
    b = R.Builder(m, heap)
    m.memory.put_bytes(R.REPLY, b"\0" * 0x100)
    payload = build(b)
    m.memory.put_bytes(R.REPLY + 8, payload)
    m.memory.write(R.REPLY, 8, arm + 2)
    blocks = dict(heap.live)
    rax = m.run(R.SELECTOR, {X.RDI: R.OUT, X.RSI: R.REPLY})
    require(rax == R.OUT, "selector result")
    require(all(a not in heap.live for a in blocks), f"arm {arm}: payload blocks still live")
    rd = lambda o: m.memory.read(R.OUT + o, 8)  # noqa: E731
    require(m.memory.read(R.OUT + R.STATUS, 2) == 200, "status 200")
    body_ptr = rd(R.BODY_PTR)
    expected_live = {body_ptr: m.memory.read(rd(R.BODY_DATA) + 8, 8), rd(R.BODY_DATA): 24,
                     rd(R.HDR_ENTRIES_PTR): rd(R.HDR_ENTRIES_CAP) * 0x68,
                     rd(R.HDR_INDICES_PTR): rd(R.HDR_INDICES_LEN) * 4}
    require(heap.live == expected_live, f"arm {arm}: live blocks after the reply")
    return m.memory.bytes_at(body_ptr, rd(R.BODY_LEN)).decode()


def sub_accounts(rows):
    def build(b):
        if rows is None:
            return struct.pack("<3Q", NONE_VEC, 0, 0)
        out = []
        for name, sub, master, ch, sp in rows:
            row = spot(b, sp) + string_bytes(b, name) + clearinghouse(ch) + sub + master
            out.append(row + bytes(ROW - len(row)))
        return vec_bytes(b, out, ROW)
    return build


A = bytes.fromhex("5ac99df645f3414876c816caa18b2d234024b487")
B = bytes.fromhex("000a1b2cff000a1b2cff000a1b2cff000a1b2cff")
C = bytes([0xFF] * 20)
D = bytes(range(0x80, 0x94))
CH1 = ([0.0] * 10, 0)
CH2 = ([1000.5, 250.25, 1000.5, 12.0, 750.0, 0.0, 750.0, 0.0, 1.5, 999.99999999999], 1710000000000)
CH3 = ([-0.0, 123456.78, -6e-11, 2.0 ** 70, 1e21, 5e-11, 0.0004882812, -1.23456789016, 0.1, 7.0],
       2 ** 64 - 1)
SP1 = (None, [], False)
SP2 = (None, [(0, b"USDC", 1000.5, 0.0, 0.0), (1, b"PURR", 123.45678901, 3.0, 17.5)], False)
SP3 = (0.25, [(150, b"HYPE", 1e-10, 2.0 ** 70, -0.0)], True)
ESC = b'q"b\\s/ \x08\x0c\n\r\t\x01\x1f\x7f \xc3\xa9\xe2\x82\xac'
CASES = [
    ("none", None),
    ("empty", []),
    ("one", [(b"Abc", A, B, CH1, SP1)]),
    ("funded", [(b"trading desk", D, A, CH2, SP2)]),
    ("two", [(b"b", C, B, CH2, SP3), (ESC, A, B, CH3, SP2)]),
    ("three", [(b"", B, C, CH3, SP1), (b"x" * 16, D, C, CH1, SP3), (b"Abc", A, C, CH2, SP2)]),
]


def generate():
    vectors, rows = [], []
    for label, case in CASES:
        body = run(19, sub_accounts(case))
        vectors.append(f"{label}\t{'-' if case is None else len(case)}\t{body}")
        parts = []
        for i, (name, sub, master, ch, sp) in enumerate(case or []):
            ch_body = run(8, lambda b, ch=ch: clearinghouse(ch))
            sp_body = run(9, lambda b, sp=sp: spot(b, sp))
            rows.append(f"{label}\t{i}\t{name.hex() or '-'}\t0x{sub.hex()}\t0x{master.hex()}\t{ch_body}\t{sp_body}")
            parts.append('{"name":' + json.dumps(name.decode(), ensure_ascii=False, separators=(",", ":"))
                         + f',"subAccountUser":"0x{sub.hex()}","master":"0x{master.hex()}"'
                         + ',"clearinghouseState":' + ch_body + ',"spotState":' + sp_body + "}")
        composed = "null" if case is None else "[" + ",".join(parts) + "]"
        require(body == composed, f"{label}: arm 19 is not the composition of arms 8 and 9")
    return vectors, rows


def static_arms():
    off = image.offset(R.TABLE)
    for index, ctor in ARMS.items():
        arm = (R.TABLE + struct.unpack_from("<i", image.blob, off + 4 * index)[0]) & X.MASK[8]
        ins = ins_at(arm)
        while ins.mnemonic != "call" or not ins.op_str.startswith("0x"):
            ins = ins_at(ins.address + ins.size)
        require(ins.op_str == hex(ctor), f"arm {index} calls {ins.op_str}")
        lines.append(f"arm {index} {arm:#x} calls {ctor:#x} at {ins.address:#x}")


static_arms()
vectors, rows = generate()
lines.append(f"# interpreted: {len(vectors)} subAccounts replies (arm 19), {len(rows)} rows; each equals")
lines.append("# [{name, subAccountUser, master, clearinghouseState: arm 8 body, spotState: arm 9 body}]")
lines.append(vectors[2])

# Corruption controls: a patched byte of the row writer or its entries must change some reply.
mutants = [
    (0x2F135F3, 0x7B, 0x7C),  # '{' of the row
    (0x2F1361B, 0x04, 0x03),  # "name" length
    (0x2F1364C, 0x0E, 0x0D),  # "subAccountUser" length
    (0x2F1366C, 0x44, 0x30),  # master offset +0x144 -> +0x130
    (0x2F13699, 0xC0, 0xC8),  # clearinghouse offset
    (0x2F136AA, 0x12, 0x11),  # "clearinghouseState" length
    (0x2F16010, 0x09, 0x08),  # "spotState" length
]
for va, old, new in mutants:
    require(image.blob[image.offset(va)] == old, f"mutant byte {va:#x}")
    killed = False
    for (label, case), want in zip(CASES, vectors):
        try:
            got = f"{label}\t{'-' if case is None else len(case)}\t{run(19, sub_accounts(case), {va: new})}"
        except (X.Halt, SystemExit, UnicodeDecodeError, R.Fail, X.EvidenceError, X.Panicked):
            got = None
        if got != want:
            killed = True
            break
    require(killed, f"mutant {va:#x} survived")
    lines.append(f"mutant {va:#x} {old:#04x}->{new:#04x} rejected")

(HERE / "vectors.tsv").write_text("case\trows\treply\n" + "\n".join(vectors) + "\n", encoding="utf-8")
(HERE / "rows.tsv").write_text("case\tindex\tname_hex\tsub\tmaster\tclearinghouse_state\tspot_state\n"
                               + "\n".join(rows) + "\n", encoding="utf-8")
print("\n".join(lines))
