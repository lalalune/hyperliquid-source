#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: subAccounts2 rows list the clearinghouseState of each DEX the sub-account uses.

Static reading of the pinned ELF plus the shared offline interpreter. The target is never executed.
The reply selector 0x2f00c30 is run through tools/x86_115.py with the machine and allocator of
RE-015-i3921-info-reply-bytes-115 (every function below the selector runs from #115 bytes; only
jemalloc malloc/realloc/sdallocx and libc mem* are served, and every payload block must be freed
with its exact size). Arm 20 (subAccounts2) is run on constructed rows, and arms 8
(clearinghouseState) and 9 (spotClearinghouseState) on the same nested values.

Writes observations.txt (anchors, run summary), vectors.tsv and rows.tsv beside this file.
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
for va in [0x2a35de0, 0x236be20, 0x2cfa800, 0x24c8280, 0x2b91f90, 0x2efac90, 0x2f13750,
           0x2ec1920, 0x2eaefc0, 0x2f15ec0, 0x2ec3d60, 0x2ede720]:
    start, end = image.exact_fde(va)
    require(start == va, f"FDE start {va:#x}")
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# reader 0x2a35de0 (timed closure of request 19): no DEX selection, rows of state +0x47c8")
anchor(0x2a35f10, "mov r15, qword ptr [r14 + 0xb00]", "exchange")
anchor(0x2a35f17, "lea rdi, [r15 + 0x47c8]", "sub-account rows of each owner")
anchor(0x2a35f23, "call 0x4716880", "row lookup")
anchor(0x2a35f2b, "je 0x2a360cb", "miss: None")
anchor(0x2a35f39, "shl rax, 6", "64-byte source rows")
anchor(0x2a35f5c, "call 0x236be20", "collect owned rows")
anchor(0x2a360cb, "movabs rax, 0x8000000000000000", "None: capacity niche of Option<Vec>")
anchor(0x2a360d5, "mov word ptr [rsp + 0xe0], 0x1a2", "success tag in both cases")

lines.append("# collector 0x236be20: 272-byte rows from the constructor")
anchor(0x236be45, "imul r12, rbp, 0x110", "row size 0x110")
anchor(0x236beb9, "call 0x2cfa800", "row constructor")

lines.append("# row constructor 0x2cfa800: one clearinghouseState per DEX the sub-account uses")
anchor(0x2cfa85e, "mov rax, qword ptr [rdx + 0x1340]", "DEX count")
anchor(0x2cfa86e, "mov r14, qword ptr [r15 + 0x1338]", "DEX rows")
anchor(0x2cfa875, "imul rax, rax, 0x510", "0x510-byte DEX rows, in registry order")
anchor(0x2cfa8be, "lea rdi, [r14 + 0x60]", "user records of the DEX")
anchor(0x2cfa8c5, "call 0x4716be0", "user record lookup")
anchor(0x2cfa8e2, "cmove rax, rcx", "miss: the shared default record 0x64fda80")
anchor(0x2cfa8e6, "cmp qword ptr [rax + 0x48], 0", "cross balance word")
anchor(0x2cfa8eb, "jne 0x2cfa8f8", "nonzero: included")
anchor(0x2cfa8ed, "cmp qword ptr [rax + 0x20], 0", "nonzero-position count")
anchor(0x2cfa8f2, "je 0x2cfaf7a", "both zero: the DEX is skipped")
anchor(0x2cfa8f8, "cmp qword ptr [r14 + 0x378], r13", "DEX name absent (i64::MIN) on the first DEX")
anchor(0x2cfa905, "mov r12d, 1", "absent: empty key \"\"")
anchor(0x2cfa933, "mov dword ptr [rsp + 0x1b0], 0", "scope {u32 0, state}")
anchor(0x2cfa969, "mov r8, rax", "the selected user record")
anchor(0x2cfa971, "call 0x2b91f90", "clearinghouseState of the sub-account on this DEX")
anchor(0x2b91fb5, "test r8, r8", "a given record skips the lookup of 0x2b91fd4")
anchor(0x2cfaadb, "call 0x24c8280", "find the key in the sorted pairs")
anchor(0x24c82f5, "call qword ptr [rip + 0x4017855]", "bytewise compare (GOT 0x64dfb50), then length")
anchor(0x24c83a8, "shr rbx, 1", "binary search")
anchor(0x2cfabfc, "call 0x24bbed0", "insert at the found index")
anchor(0x2cfb1ed, "xor ecx, ecx", "spot mode 0 (subAccounts passes 1 at 0x2cfa6ea)")
anchor(0x2cfb1ef, "call 0x296a390", "spot state of the sub-account")
anchor(0x2cfb217, "call 0x2a8a600", "account record")
anchor(0x2cfb21c, "movzx ecx, byte ptr [rax + 0x3c]", "account class")
anchor(0x2cfb220, "cmp ecx, 4", "class 4:")
anchor(0x2cfb225, "mov bpl, 3", "  portfolioMargin")
anchor(0x2cfb228, "cmp byte ptr [r15 + 0x7b8], 1", "  exchange +0x7b8 == 1: disabled")
anchor(0x2cfb234, "cmp byte ptr [r15 + 0x7b9], 0", "other class, exchange +0x7b9 set: disabled")
anchor(0x2cfb23e, "mov bpl, 1", "disabled")
anchor(0x2cfb246, "mov ebp, 0x4020100", "class 0..3 -> 0, 1, 2, 4")
anchor(0x2cfb24b, "shr ebp, cl", "byte class of the table")
anchor(0x2cfb27a, "movups xmmword ptr [r14 + 0xe0], xmm0", "subAccountUser at +0xe0")
anchor(0x2cfb28a, "movups xmmword ptr [r14 + 0xf4], xmm0", "master at +0xf4")
anchor(0x2cfb2b0, "movups xmmword ptr [r14 + 0xc0], xmm0", "pairs at +0xc0")
anchor(0x2cfb2c5, "mov edx, 0xa8", "spot value at +0")
anchor(0x2cfb2d3, "mov byte ptr [r14 + 0x108], bpl", "abstraction at +0x108")

lines.append("# row writer 0x2f13750")
for va, text, note in [
    (0x2f13770, "mov byte ptr [rcx + rax], 0x7b", "{"),
    (0x2f13787, "lea rcx, [rbx + 0xa8]", "name at +0xa8"),
    (0x2f1378e, "lea rsi, [rip - 0x2ab968d]", "key 0x45a108"),
    (0x2f1379a, "mov edx, 4", "key length"),
    (0x2f137b8, "lea rcx, [rbx + 0xe0]", "subAccountUser at +0xe0"),
    (0x2f137bf, "lea rsi, [rip - 0x28cf5ea]", "key 0x6441dc"),
    (0x2f137cb, "mov edx, 0xe", "key length"),
    (0x2f137e9, "lea rcx, [rbx + 0xf4]", "master at +0xf4"),
    (0x2f137f0, "lea rsi, [rip - 0x28cf60d]", "key 0x6441ea"),
    (0x2f137fc, "mov edx, 6", "key length"),
    (0x2f13816, "lea rcx, [rbx + 0xc0]", "pairs at +0xc0"),
    (0x2f1381d, "lea rsi, [rip - 0x28cf634]", "key 0x6441f0"),
    (0x2f13829, "mov edx, 0x17", "key length"),
    (0x2f1382e, "call 0x2ec1920", "dexToClearinghouseState entry"),
    (0x2f13840, "call 0x2f16000", "spotState entry (as subAccounts)"),
    (0x2f1384a, "add rbx, 0x108", "abstraction at +0x108"),
    (0x2f13851, "cmp byte ptr [rbx], 0", "0 (default): field omitted"),
    (0x2f1385e, "call 0x2f15ec0", "abstraction entry"),
    (0x2f15ec8, "lea rsi, [rip - 0x28d1d7c]", "key 0x644153"),
    (0x2f15ecf, "mov edx, 0xb", "key length"),
    (0x2f15ed4, "jmp 0x2ec3d60", "entry"),
    (0x2ec3e1a, "jmp 0x2ede720", "value: the abstraction name"),
    (0x2ede724, "lea rcx, [rip - 0x289c7eb]", "jump table 0x641f40"),
    (0x2ec19d2, "jno 0x2ec19f8", "first word not i64::MIN: ring {cap, ptr, head, len}"),
    (0x2ec1a99, "call 0x2eaefc0", "sequence of pairs"),
    (0x2eaf037, "mov byte ptr [rax + rsi], 0x5b", "["),
    (0x2eaf082, "lea rax, [r15 + 0x18]", "value at +0x18 of a pair"),
    (0x2eaf07b, "lea rbp, [r15 + 0x88]", "136-byte pairs"),
]:
    anchor(va, text, note)
literal(0x45A108, b"name")
literal(0x6441DC, b"subAccountUser")
literal(0x6441EA, b"master")
literal(0x6441F0, b"dexToClearinghouseState")
literal(0x644153, b"abstraction")

NAMES = {}
table = 0x641F40
for index, (va, length) in enumerate([(0x6420B6, 7), (0x459BF8, 8), (0x6420BD, 14), (0x6420CB, 15),
                                      (0x6420DA, 14)]):
    target = (table + struct.unpack_from("<i", image.blob, image.offset(table) + 4 * index)[0]) & X.MASK[8]
    text = bytes(image.blob[image.offset(va):image.offset(va) + length]).decode()
    NAMES[index] = text
    lines.append(f"abstraction {index} -> {target:#x} {text!r}")

# ---------------------------------------------------------------- interpreted replies

ARMS = {20: 0x2EFAC90, 8: 0x2EFA180, 9: 0x2EFE550}
NONE_VEC = 1 << 63      # capacity niche of Option<Vec<_>> (drop 0x2f025a0)
NO_MAP = (1 << 63) + 1  # absent optional map (0x2f0ec38)
ROW, PAIR, SPOT, BALANCE = 0x110, 0x88, 0xA8, 0x80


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


def ring_bytes(b, rows, head):
    """{cap, ptr, head, len}: the logical row i sits at physical (head + i) % cap."""
    if not rows:
        return struct.pack("<4Q", 0, 8, 0, 0)
    cap = len(rows) + (1 if head else 0)
    p = b.heap.take(PAIR * cap)
    for i, row in enumerate(rows):
        require(len(row) == PAIR, "pair size")
        b.m.memory.put_bytes(p + ((head + i) % cap) * PAIR, row)
    return struct.pack("<4Q", cap, p, head, len(rows))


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


def sub_accounts2(rows):
    def build(b):
        if rows is None:
            return struct.pack("<3Q", NONE_VEC, 0, 0)
        out = []
        for name, sub, master, dexes, head, sp, abstraction in rows:
            pairs = [string_bytes(b, dex) + clearinghouse(ch) for dex, ch in dexes]
            row = spot(b, sp) + string_bytes(b, name) + ring_bytes(b, pairs, head) + sub + master
            row += bytes([abstraction])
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
    ("no-dex", [(b"Abc", A, B, [], 0, SP1, 0)]),
    ("main", [(b"trading desk", D, A, [(b"", CH2)], 0, SP2, 0)]),
    ("named", [(b"b", C, B, [(b"", CH1), (b"xyz", CH3)], 0, SP3, 1),
               (ESC, A, B, [(b"abc", CH2)], 0, SP2, 2)]),
    ("wrapped", [(b"", B, C, [(b"", CH3), (b"flx", CH1), (b"xyz", CH2)], 2, SP1, 3),
                 (b"x" * 16, D, C, [(ESC, CH2)], 0, SP3, 4),
                 (b"Abc", A, C, [], 0, SP2, 0)]),
]


def composed(label, case, rows):
    if case is None:
        return "null", []
    parts, nested = [], []
    for index, (name, sub, master, dexes, head, sp, abstraction) in enumerate(case):
        dex_bodies, cells = [], []
        for dex, ch in dexes:
            body = run(8, lambda b, ch=ch: clearinghouse(ch))
            dex_bodies.append("[" + json.dumps(dex.decode(), ensure_ascii=False, separators=(",", ":"))
                              + "," + body + "]")
            nested.append(body)
            cells += [dex.hex() or "-", body]
        sp_body = run(9, lambda b, sp=sp: spot(b, sp))
        nested.append(sp_body)
        rows.append("\t".join([label, str(index), name.hex() or "-", "0x" + sub.hex(), "0x" + master.hex(),
                                str(abstraction), sp_body] + cells))
        text = ('{"name":' + json.dumps(name.decode(), ensure_ascii=False, separators=(",", ":"))
                + f',"subAccountUser":"0x{sub.hex()}","master":"0x{master.hex()}"'
                + ',"dexToClearinghouseState":[' + ",".join(dex_bodies) + "]"
                + ',"spotState":' + sp_body)
        if abstraction:
            text += f',"abstraction":"{NAMES[abstraction]}"'
        parts.append(text + "}")
    return "[" + ",".join(parts) + "]", nested


def generate():
    vectors, rows, nested_count = [], [], 0
    for label, case in CASES:
        body = run(20, sub_accounts2(case))
        want, nested = composed(label, case, rows)
        nested_count += len(nested)
        require(body == want, f"{label}: arm 20 is not the composition of arms 8 and 9\n{body}\n{want}")
        vectors.append(f"{label}\t{'-' if case is None else len(case)}\t{body}")
    return vectors, rows, nested_count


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
vectors, rows, nested_count = generate()
lines.append(f"# interpreted: {len(vectors)} subAccounts2 replies (arm 20); each equals")
lines.append("# [{name, subAccountUser, master, dexToClearinghouseState: [[dex, arm 8 body], ...],")
lines.append(f"#   spotState: arm 9 body, abstraction unless 0}}], {nested_count} nested arm 8/9 replies")
lines.append(vectors[3])

# Corruption controls: a patched byte of the row writer or its entries must change some reply.
mutants = [
    (0x2F13773, 0x7B, 0x7C),  # '{' of the row
    (0x2F137EC, 0xF4, 0xE0),  # master offset +0xf4 -> +0xe0
    (0x2F1382A, 0x17, 0x16),  # "dexToClearinghouseState" length
    (0x2F13819, 0xC0, 0xC8),  # pairs offset
    (0x2F1384D, 0x08, 0x09),  # abstraction offset +0x108 -> +0x109
    (0x2F15ED0, 0x0B, 0x0A),  # "abstraction" length
    (0x2EAF085, 0x18, 0x20),  # value offset within a pair
]
for va, old, new in mutants:
    require(image.blob[image.offset(va)] == old, f"mutant byte {va:#x}")
    killed = False
    for (label, case), want in zip(CASES, vectors):
        try:
            got = f"{label}\t{'-' if case is None else len(case)}\t{run(20, sub_accounts2(case), {va: new})}"
        except (X.Halt, SystemExit, UnicodeDecodeError, R.Fail, X.EvidenceError, X.Panicked):
            got = None
        if got != want:
            killed = True
            break
    require(killed, f"mutant {va:#x} survived")
    lines.append(f"mutant {va:#x} {old:#04x}->{new:#04x} rejected")

(HERE / "vectors.tsv").write_text("case\trows\treply\n" + "\n".join(vectors) + "\n", encoding="utf-8")
(HERE / "rows.tsv").write_text("case\tindex\tname_hex\tsub\tmaster\tabstraction\tspot_state\t(dex_hex\tclearinghouse_state)...\n"
                               + "\n".join(rows) + "\n", encoding="utf-8")
print("\n".join(lines))
