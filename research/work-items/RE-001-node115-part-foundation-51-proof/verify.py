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

sha = lambda b: hashlib.sha256(b).hexdigest()
data = (root / "artifacts/node/115/hl-node").read_bytes()
if not (sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", sha(data), platform.machine(), platform.python_version(), cs.__version__)
secs = sections(data)
_, frames = eh_frame_records(data, secs)
base, end = 0x433d930, 0x433da51
for start, stop in [(base, end), (0x162a290, 0x162a42b),
                    (0x3cc83c0, 0x3cc87a2), (0x3f15c10, 0x3f15db0)]:
    if not ([f["end"] for f in frames if f["start"] == start] == [stop]):
        raise AssertionError()
    print("FDE", hex(start), hex(stop), stop-start)


def read(v, size):
    off, = [s["offset"] + v - s["address"] for s in secs if s["type"] != 8
            and s["address"] <= v and v + size <= s["address"] + s["size"]]
    return data[off:off+size]


body = read(base, end-base)
if not (sha(body) == "267e58119dafad638ffbe9264731c13dd17fd7c2217edc1b4a8dfc8b42af58f5"):
    raise AssertionError()
if not (sha(read(0x162a290, 411)) == "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5"):
    raise AssertionError()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(body, base)}
if not (sum(i.size for i in ins.values()) == len(body)):
    raise AssertionError()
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
if not (seen == set(ins)):
    raise AssertionError()
for i in ins.values():
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def rip(pc):
    i = ins[pc]
    if not (i.reg_name(i.operands[-1].mem.base) == "rip"):
        raise AssertionError()
    return pc + i.size + i.disp


if not ([i.address for i in ins.values() if i.mnemonic == "call"] == [
    0x433d961, 0x433d969, 0x433d99e]):
    raise AssertionError()
if not ([ins[v].operands[0].imm for v in (0x433d961, 0x433d969)] == [0x3cc83c0, 0x3f15c10]):
    raise AssertionError()
slot = rip(0x433d99e)
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
rel, = [(n, t, a) for n, (v, t, a) in enumerate(struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"]+rela["size"]])) if v == slot]
if not (rel[1:] == (8, 0x162a290)):
    raise AssertionError()
print("call via", hex(slot), "RELA file", hex(rela["offset"]+24*rel[0]), "->", hex(rel[2]))
scale, infinity = [struct.unpack("<d", read(rip(v), 8))[0] for v in (0x433d9d1, 0x433d9e5)]
if not ((scale, infinity) == (1e9, math.inf)):
    raise AssertionError()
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
if not (mutant[0x433da11].operands[1].imm == 124):
    raise AssertionError()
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
if not (set(counts) == {0, 1, 2, 255} and corrupt):
    raise AssertionError()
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
        if not (result.returncode != 0 and b"case 0" in result.stderr):
            raise AssertionError()
        print("ID 125 -> 124 rejected", result.returncode,
              next(x for x in result.stderr.decode().splitlines() if "case 0" in x))
