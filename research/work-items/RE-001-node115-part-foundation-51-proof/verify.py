"""Offline, static #115 caller projection. Only the authored Rust is executed."""
import collections
import hashlib
import itertools
import math
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs

if not __debug__:
    raise SystemExit("assertions required")
root = Path(__file__).resolve().parents[3]
packet = Path(__file__).resolve().parent
crate = root / "src/node115-packed-date-difference"
sys.path.insert(0, str(root / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 x86_64 3.12.3 5.0.7', 'FDE 0x433d930 0x433da51 289', 'FDE 0x162a290 0x162a42b 411', 'FDE 0x3cc83c0 0x3cc87a2 994', 'FDE 0x3f15c10 0x3f15db0 416', 'caller 267e58119dafad638ffbe9264731c13dd17fd7c2217edc1b4a8dfc8b42af58f5 87 instructions', '433d930 55                   push rbp', '433d931 4157                 push r15', '433d933 4156                 push r14', '433d935 4155                 push r13', '433d937 4154                 push r12', '433d939 53                   push rbx', '433d93a 4883ec48             sub rsp, 0x48', '433d93e 4d89ce               mov r14, r9', '433d941 4c89c3               mov rbx, r8', '433d944 4989cf               mov r15, rcx', '433d947 4989d5               mov r13, rdx', '433d94a 89f5                 mov ebp, esi', '433d94c 4889fe               mov rsi, rdi', '433d94f 0f1001               movups xmm0, xmmword ptr [rcx]', '433d952 0f290424             movaps xmmword ptr [rsp], xmm0', '433d956 4c8d642418           lea r12, [rsp + 0x18]', '433d95b 4889e2               mov rdx, rsp', '433d95e 4c89e7               mov rdi, r12', '433d961 e85aaa98ff           call 0x3cc83c0', '433d966 4c89e7               mov rdi, r12', '433d969 e8a282bdff           call 0x3f15c10', '433d96e 4989c4               mov r12, rax', '433d971 488d7008             lea rsi, [rax + 8]', '433d975 83780800             cmp dword ptr [rax + 8], 0', '433d979 750e                 jne 0x433d989', '433d97b 418b4508             mov eax, dword ptr [r13 + 8]', '433d97f 894608               mov dword ptr [rsi + 8], eax', '433d982 498b4500             mov rax, qword ptr [r13]', '433d986 488906               mov qword ptr [rsi], rax', '433d989 418b4508             mov eax, dword ptr [r13 + 8]', '433d98d 418944241c           mov dword ptr [r12 + 0x1c], eax', '433d992 498b4500             mov rax, qword ptr [r13]', '433d996 4989442414           mov qword ptr [r12 + 0x14], rax', '433d99b 4c89ef               mov rdi, r13', '433d99e ff151c361a02         call qword ptr [rip + 0x21a361c]', '433d9a4 4885c0               test rax, rax', '433d9a7 0f98c1               sets cl', '433d9aa 85d2                 test edx, edx', '433d9ac 400f9fc6             setg sil', '433d9b0 4020ce               and sil, cl', '433d9b3 400fb6ce             movzx ecx, sil', '433d9b7 4801c8               add rax, rcx', '433d9ba 8db2003665c4         lea esi, [rdx - 0x3b9aca00]', '433d9c0 84c9                 test cl, cl', '433d9c2 0f44f2               cmove esi, edx', '433d9c5 0f57c0               xorps xmm0, xmm0', '433d9c8 f2480f2ac0           cvtsi2sd xmm0, rax', '433d9cd f20f2ace             cvtsi2sd xmm1, esi', '433d9d1 f20f5e0d77b311fc     divsd xmm1, qword ptr [rip - 0x3ee4c89]', '433d9d9 f20f58c8             addsd xmm1, xmm0', '433d9dd 660f57c0             xorpd xmm0, xmm0', '433d9e1 f20f5fc8             maxsd xmm1, xmm0', '433d9e5 660f2e0d23b611fc     ucomisd xmm1, qword ptr [rip - 0x3ee49dd]', '433d9ed 7404                 je 0x433d9f3', '433d9ef 660f28c1             movapd xmm0, xmm1', '433d9f3 f2410f100c24         movsd xmm1, qword ptr [r12]', '433d9f9 41803f01             cmp byte ptr [r15], 1', '433d9fd 7523                 jne 0x433da22', '433d9ff 4080fd02             cmp bpl, 2', '433da03 751d                 jne 0x433da22', '433da05 660f2ec1             ucomisd xmm0, xmm1', '433da09 7635                 jbe 0x433da40', '433da0b 498b4f08             mov rcx, qword ptr [r15 + 8]', '433da0f 31c0                 xor eax, eax', '433da11 4883f97d             cmp rcx, 0x7d', '433da15 742b                 je 0x433da42', '433da17 4881f987000000       cmp rcx, 0x87', '433da1e 7422                 je 0x433da42', '433da20 eb06                 jmp 0x433da28', '433da22 660f2ec1             ucomisd xmm0, xmm1', '433da26 7618                 jbe 0x433da40', '433da28 48b801a0724e18090000 movabs rax, 0x9184e72a001', '433da32 4939c6               cmp r14, rax', '433da35 0f9cc1               setl cl', '433da38 20d9                 and cl, bl', '433da3a b002                 mov al, 2', '433da3c 28c8                 sub al, cl', '433da3e eb02                 jmp 0x433da42', '433da40 31c0                 xor eax, eax', '433da42 4883c448             add rsp, 0x48', '433da46 5b                   pop rbx', '433da47 415c                 pop r12', '433da49 415d                 pop r13', '433da4b 415e                 pop r14', '433da4d 415f                 pop r15', '433da4f 5d                   pop rbp', '433da50 c3                   ret', 'call via 0x64e0fc0 RELA file 0x139788 -> 0x162a290', 'constants 0x458d50 1000000000.0 0x459010 inf', 'vectors 24576 0730927e0e775791eb852ed61143462bde80b2ba44a0ef8374f3a209881464c1 [(0, 11040), (1, 1848), (2, 5544), (255, 6144)] mutant changes 672', 'rustc 1.95.0 (59807616e 2026-04-14)', 'opt 0 Rust return + both timestamp triples matched: 24576', 'ID 125 -> 124 rejected 101 assertion `left == right` failed: case 0', 'opt 3 Rust return + both timestamp triples matched: 24576', 'ID 125 -> 124 rejected 101 assertion `left == right` failed: case 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


sha = lambda b: hashlib.sha256(b).hexdigest()
data = (root / "artifacts/node/115/hl-node").read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(data), platform.machine(), platform.python_version(), cs.__version__)
secs = sections(data)
_, frames = eh_frame_records(data, secs)
base, end = 0x433d930, 0x433da51
for start, stop in [(base, end), (0x162a290, 0x162a42b),
                    (0x3cc83c0, 0x3cc87a2), (0x3f15c10, 0x3f15db0)]:
    assert [f["end"] for f in frames if f["start"] == start] == [stop]
    print("FDE", hex(start), hex(stop), stop-start)


def read(v, size):
    off, = [s["offset"] + v - s["address"] for s in secs if s["type"] != 8
            and s["address"] <= v and v + size <= s["address"] + s["size"]]
    return data[off:off+size]


body = read(base, end-base)
assert sha(body) == "267e58119dafad638ffbe9264731c13dd17fd7c2217edc1b4a8dfc8b42af58f5"
assert sha(read(0x162a290, 411)) == "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(body, base)}
assert sum(i.size for i in ins.values()) == len(body)
print("caller", sha(body), len(ins), "instructions")
pending, seen = [base], set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = ins[pc]
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic not in ("ret", "jmp"):
        pending.append(pc+i.size)
assert seen == set(ins)
for i in ins.values():
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def rip(pc):
    i = ins[pc]
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return pc + i.size + i.disp


assert [i.address for i in ins.values() if i.mnemonic == "call"] == [
    0x433d961, 0x433d969, 0x433d99e]
assert [ins[v].operands[0].imm for v in (0x433d961, 0x433d969)] == [0x3cc83c0, 0x3f15c10]
slot = rip(0x433d99e)
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
rel, = [(n, t, a) for n, (v, t, a) in enumerate(struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"]+rela["size"]])) if v == slot]
assert rel[1:] == (8, 0x162a290)
print("call via", hex(slot), "RELA file", hex(rela["offset"]+24*rel[0]), "->", hex(rel[2]))
scale, infinity = [struct.unpack("<d", read(rip(v), 8))[0] for v in (0x433d9d1, 0x433d9e5)]
assert (scale, infinity) == (1e9, math.inf)
print("constants", hex(rip(0x433d9d1)), scale, hex(rip(0x433d9e5)), infinity)

# Specialize the date helper to year zero, ordinal 1 or 2, no leap seconds.
# The fixture domain permits exact integer subtraction before normalization.
def projection(first, now):
    if first[0] == 0:
        first = now
    if not (first[0] >> 4 and now[0] >> 4):
        return first, None
    d, s, n = (a-b for a, b in zip(now, first))
    sec, ns = divmod(((d >> 4)*86400 + s)*10**9 + n, 10**9)
    adjust = int(sec < 0 and ns > 0)
    value = float(ns - adjust*10**9)/scale + float(sec+adjust)
    clipped = max(value, 0.0)
    return first, 0.0 if clipped == infinity else clipped


# Follow the actual conditional successors from the threshold load to the
# common epilogue. Only operands used on these paths are represented.
def decision(code, elapsed, threshold, tag, ident, mode, flags, signed):
    if elapsed is None:
        return 255
    regs = {"byte ptr [r15]": tag, "bpl": mode, "r14": signed, "bl": flags}
    pc = 0x433d9f9
    while pc != 0x433da42:
        i = code[pc]
        op = i.mnemonic
        pc += i.size
        if op == "cmp":
            lhs = regs[i.op_str.split(",")[0]]
            rhs = regs["rax"] if i.op_str.endswith(", rax") else i.operands[1].imm
            equal, less = lhs == rhs, lhs < rhs
        elif op == "ucomisd":
            below_equal = math.isnan(threshold) or elapsed <= threshold
        elif op in ("jne", "je", "jbe", "jmp"):
            if ((op == "jne" and not equal) or (op == "je" and equal)
                    or (op == "jbe" and below_equal) or op == "jmp"):
                pc = i.operands[0].imm
        elif op == "movabs":
            regs["rax"] = i.operands[1].imm
        elif op == "mov" and i.op_str.startswith("rcx,"):
            regs["rcx"] = ident
        elif op == "xor":
            al = 0
        elif op == "setl":
            cl = int(less)
        elif op == "and":
            cl &= regs["bl"]
        elif op == "mov":
            al = i.operands[1].imm
        elif op == "sub":
            al -= cl
        else:
            raise ValueError(i.op_str)
    return al


# Change the encoded first ID, then re-decode and compare against unchanged Rust.
bad = bytearray(body)
bad[0x433da11-base+ins[0x433da11].imm_offset] ^= 1
mutant = dict(ins)
mutant[0x433da11] = next(md.disasm(bytes(bad[0x433da11-base:]), 0x433da11))
assert mutant[0x433da11].operands[1].imm == 124
origin = (16, 1, 0)
pairs = [((0, 9, 8), origin), (origin, origin), (origin, (16, 1, 1)),
         (origin, (16, 0, 999999999)), (origin, (16, 2, 250000000)),
         (origin, (32, 0, 1)), ((1, 0, 0), origin), (origin, (0, 0, 0))]
counts = collections.Counter()
rows, corrupt = [], []
for old, now in pairs:
    first, elapsed = projection(old, now)
    t = elapsed or 0.0
    for args in itertools.product(
            [-math.inf, -1., 0., math.nextafter(t, -math.inf), t,
             math.nextafter(t, math.inf), math.inf, math.nan],
            [0, 1], [2**32+125, 124, 125, 134, 135, 136], [2, 3], [0, 1, 254, 255],
            [-2**63, 10**13, 10**13+1, 2**63-1]):
        out = decision(ins, elapsed, *args)
        wrong = decision(mutant, elapsed, *args)
        counts[out] += 1
        bits, = struct.unpack("<Q", struct.pack("<d", args[0]))
        fields = (*old, *now, bits, *args[1:-1], args[-1] % 2**64, out, *first, *now)
        rows.append(" ".join(map(str, fields)))
        if wrong != out:
            corrupt.append(" ".join(map(str, (*fields[:12], wrong, *fields[13:]))))
payload = ("\n".join(rows)+"\n").encode()
assert set(counts) == {0, 1, 2, 255} and corrupt
print("vectors", len(rows), sha(payload), sorted(counts.items()), "mutant changes", len(corrupt))
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    lib = Path(tmp) / "libnode115_packed_date_difference.rlib"
    exe = Path(tmp) / "check"
    for opt in ("0", "3"):
        cmd = rust + ["--edition=2021", "-C", "opt-level="+opt]
        subprocess.run(cmd+["--crate-name", "node115_packed_date_difference", "--crate-type=rlib",
                            crate/"src/lib.rs", "-o", lib], check=True)
        dep = ["--extern", "node115_packed_date_difference="+str(lib)]
        caller = Path(tmp) / "libelapsed.rlib"
        subprocess.run(cmd+dep+["--crate-type=rlib", crate/"src/elapsed.rs",
                                "-o", caller], check=True)
        subprocess.run(cmd+dep+["-L", "dependency="+tmp, packet/"check.rs", "--extern", "elapsed="+str(caller),
                            "-o", exe], check=True)
        print("opt", opt, subprocess.check_output([exe], input=payload).decode().strip())
        result = subprocess.run([exe], input=(corrupt[0]+"\n").encode(), capture_output=True)
        assert result.returncode != 0 and b"case 0" in result.stderr
        print("ID 125 -> 124 rejected", result.returncode,
              next(x for x in result.stderr.decode().splitlines() if "case 0" in x))
