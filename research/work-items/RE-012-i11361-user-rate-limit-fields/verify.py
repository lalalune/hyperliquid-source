#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the userRateLimit reply fields of node #115 are the words of the rate budget 0x2b91990.

Static reading of the pinned ELF. The target is never executed. The request-21 timed closure
0x2a3bf20 calls 0x2b91990 and copies its result into the 32-byte reply payload; the payload order
is taken from the interpreted arm-22 replies of RE-015-i3921-info-reply-bytes-115 (replies.tsv).
Prints the observations; observations.txt beside this file must equal the output.
"""
import pathlib
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

image = X.load_image()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
lines = [f"Linux x86-64 node #115 {X.SHA256}"]


def require(ok, label):
    if not ok:
        raise SystemExit(f"FAILED: {label}")


def anchor(va, text, note):
    off = image.offset(va)
    ins = next(cs.disasm(image.blob[off:off + 16], va))
    got = f"{ins.mnemonic} {ins.op_str}".strip()
    require(got == text, f"{va:#x}: {got!r} != {text!r}")
    lines.append(f"{va:#x} {ins.bytes.hex()} {got} ; {note}")


def f64_at(va):
    return struct.unpack("<d", bytes(image.blob[image.offset(va):image.offset(va) + 8]))[0]


lines.append("# FDE extents")
for va in [0x2a3bf20, 0x2b91990]:
    start, end = image.exact_fde(va)
    require(start == va, f"FDE start {va:#x}")
    lines.append(f"FDE {start:#x}..{end:#x}")

lines.append("# closure 0x2a3bf20 (timed closure of request 21, w20 table): out = rdi")
anchor(0x2a3bf31, "mov qword ptr [rsp + 0x30], rdi", "reply payload")
anchor(0x2a3bf36, "mov r14, qword ptr [rsi]", "state")
anchor(0x2a3bf43, "movups xmm0, xmmword ptr [rsi + 0x10]", "user (20 bytes from capture +0x10)")
anchor(0x2a3c056, "mov rsi, qword ptr [r14 + 0xb00]", "exchange")
anchor(0x2a3c05d, "lea rdi, [rsp + 0x50]", "budget at rsp+0x50")
anchor(0x2a3c067, "call 0x2b91990", "rate budget (also at 0x2a3c243 on the timed path)")
anchor(0x2a3c243, "call 0x2b91990", "rate budget, second path")
anchor(0x2a3c06c, "movups xmm0, xmmword ptr [rsp + 0x58]", "budget +0x08, +0x10")
anchor(0x2a3c079, "movsd xmm0, qword ptr [rsp + 0x50]", "budget +0x00 (u64)")
anchor(0x2a3c086, "mov rax, qword ptr [rsp + 0x68]", "budget +0x18")
anchor(0x2a3c093, "subpd xmm0, xmmword ptr [rip - 0x25ebf2b]", "u64 -> f64 (0x451210/0x450170)")
anchor(0x2a3c0a7, "divsd xmm1, qword ptr [rip - 0x25e2c17]", "divided by the f64 at 0x459498")
require(f64_at(0x459498) == 100.0, "0x459498 is 100.0")
lines.append("0x459498 f64 100.0")
anchor(0x2a3c250, "mov r12, qword ptr [rsp + 0x50]", "second path: budget +0x00")
anchor(0x2a3c255, "movupd xmm0, xmmword ptr [rsp + 0x58]", "second path: budget +0x08, +0x10")
anchor(0x2a3c264, "mov rax, qword ptr [rsp + 0x68]", "second path: budget +0x18")
anchor(0x2a3c4d4, "divsd xmm1, qword ptr [rip - 0x25e3044]", "second path: total / 100.0 (0x459498)")
anchor(0x2a3c465, "movsd qword ptr [r13], xmm0", "payload +0x00 = budget +0x00 / 100")
anchor(0x2a3c473, "movups xmmword ptr [r13 + 8], xmm0", "payload +0x08, +0x10 = budget +0x08, +0x10")
anchor(0x2a3c480, "mov qword ptr [r13 + 0x18], rax", "payload +0x18 = budget +0x18")

lines.append("# rate budget 0x2b91990: words of the result")
anchor(0x2b919bd, "call 0x2a8a600", "account record of the user")
anchor(0x2b919dd, "call 0x2a8b0a0", "user fold")
anchor(0x2b91ade, "add r12, r14", "total = DEX sum + fold (overflow checked at 0x2b91ae1)")
anchor(0x2b91aec, "mov rbp, qword ptr [rdx + 8]", "record +0x08")
anchor(0x2b91af0, "mov rcx, qword ptr [rdx + 0x28]", "record +0x28 (kept in rsp+0x30, r8)")
anchor(0x2b91cd6, "movabs rcx, 0x28f5c28f5c28f5c3", "(total >> 2) * this >> 66: total / 100")
anchor(0x2b91ce7, "add rdx, 0x2710", "+ 10000")
anchor(0x2b91cf3, "sub rcx, rbp", "+0x28 - +0x08")
anchor(0x2b91cf6, "cmovb rcx, rax", "saturating at 0")
anchor(0x2b91cfa, "sub rbp, r8", "+0x08 - +0x28")
anchor(0x2b91cfd, "cmovb rbp, rax", "saturating at 0")
anchor(0x2b91d0e, "mov qword ptr [rsi], r12", "result +0x00 = total")
anchor(0x2b91d11, "mov qword ptr [rsi + 8], rbp", "result +0x08 = sat(+0x08 - +0x28)")
anchor(0x2b91d15, "mov qword ptr [rsi + 0x10], rdx", "result +0x10 = 10000 + total / 100")
anchor(0x2b91d19, "mov qword ptr [rsi + 0x18], rcx", "result +0x18 = sat(+0x28 - +0x08)")

# The magic division is total / 100 for every u64 (checked at the edges of each quotient step).
for total in [0, 99, 100, 101, 2 ** 32, 2 ** 63 - 1, 2 ** 64 - 1, 1844674407370955199, 1844674407370955200]:
    q = (((total >> 2) * 0x28F5C28F5C28F5C3) >> 64) >> 2
    require(q == total // 100, f"division {total}")
lines.append("division by 0x28f5c28f5c28f5c3 equals // 100 on 9 edge values")

lines.append("# payload order: interpreted arm-22 replies of RE-015-i3921-info-reply-bytes-115")
replies = (ROOT / "research/work-items/RE-015-i3921-info-reply-bytes-115/replies.tsv").read_text()
rows = [row.split("\t") for row in replies.splitlines() if row.startswith("userRateLimit\t")]
require(len(rows) == 3, "three userRateLimit replies")
for row in rows:
    require(row[2] == "22" and row[3] == "200", "arm 22, status 200")
    lines.append(f"arm 22 {row[1]} -> {row[6]}")
require(rows[1][1] == "[f410e848400000000,42,260000,100]", "payload of the second reply")
require(rows[1][6] == '{"cumVlm":"250000.5","nRequestsUsed":42,"nRequestsCap":260000,"nRequestsSurplus":100}',
        "keys in payload order")
lines.append("# so: cumVlm = total / 100 (f64), nRequestsUsed = sat(record+0x08 - record+0x28),")
lines.append("#     nRequestsCap = 10000 + total / 100 (u64), nRequestsSurplus = sat(record+0x28 - record+0x08)")
print("\n".join(lines))
