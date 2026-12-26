"""Static #115 bindings and synthetic Rust client. Never run the captured ELF."""
import hashlib
import itertools
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_INITIAL_MISMATCH_EXACT = ['mismatch (1, (17, 120, 1), (4294967280, 0, 0), (17, 180, 0)) D[17, 120, 1]-[4294967280, 0, 0] O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335 expected D[17, 120, 1]-[4294967280, 0, 0] O4680682022337773637 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335']

def initial_mismatch_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_INITIAL_MISMATCH_EXACT else 'initial-mismatch.txt'

EXPECTED_OFFLINE_EXACT = ['RE-001 #3906 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'src/node115-latency-pair/lib.rs 49fc304dcbaf7c09e8b9b9b45e2f88628509844396449a9c1c494b34387be517', 'src/node115-packed-date-difference/src/lib.rs 15a2a4626d8dea5454d1b1990cad476b203ff63f2f1fdf1e06f804ece3365bd5', 'FDE f5fbac 51c9a70..51c9cad 573 B 143 instructions a426a545391855818dae5d702ed7e0001862df9cd4e40da48f4591fe53607e58', 'FDE cbf1bc 162a290..162a42b 411 B 112 instructions 4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5', 'slot 64ebbc0 -> 51c9a70', '54446aa ff1510750a01 call qword ptr [rip + 0x10a7510]', '59ecfcf ff15ebebaf00 call qword ptr [rip + 0xafebeb]', '5a6f9ab ff150fc2a700 call qword ptr [rip + 0xa7c20f]', 'slot 64e0fc0 -> 162a290', '51c9b20 ff159a743101 call qword ptr [rip + 0x131749a]', '51c9b95 ff1525743101 call qword ptr [rip + 0x1317425]', 'slot 64e1010 -> 1547530', '51c9b84 ff1586743101 call qword ptr [rip + 0x1317486]', '51c9c12 ff15f8733101 call qword ptr [rip + 0x13173f8]', '51c9a9f 83bbd007000000 cmp dword ptr [rbx + 0x7d0], 0', '51c9aa6 0f84f2010000 je 0x51c9c9e', '51c9aac 4d8d742418 lea r14, [r12 + 0x18]', '51c9ab1 488d8bd0070000 lea rcx, [rbx + 0x7d0]', '51c9ab8 8b4108 mov eax, dword ptr [rcx + 8]', '51c9abb 89442408 mov dword ptr [rsp + 8], eax', '51c9abf 488b01 mov rax, qword ptr [rcx]', '51c9ac2 48890424 mov qword ptr [rsp], rax', '51c9ac6 4084ed test bpl, bpl', '51c9ac9 0f84bb000000 je 0x51c9b8a', '51c9acf 4c8dbb60020000 lea r15, [rbx + 0x260]', '51c9ad6 418b742418 mov esi, dword ptr [r12 + 0x18]', '51c9adb 418b54241c mov edx, dword ptr [r12 + 0x1c]', '51c9ae0 418b442420 mov eax, dword ptr [r12 + 0x20]', '51c9ae5 8b7908 mov edi, dword ptr [rcx + 8]', '51c9ae8 897c2418 mov dword ptr [rsp + 0x18], edi', '51c9aec 488b09 mov rcx, qword ptr [rcx]', '51c9aef 48894c2410 mov qword ptr [rsp + 0x10], rcx', '51c9af4 39f1 cmp ecx, esi', '51c9af6 0f9cc1 setl cl', '51c9af9 7515 jne 0x51c9b10', '51c9afb 39542414 cmp dword ptr [rsp + 0x14], edx', '51c9aff 0f92c1 setb cl', '51c9b02 750c jne 0x51c9b10', '51c9b04 660f57c0 xorpd xmm0, xmm0', '51c9b08 39442418 cmp dword ptr [rsp + 0x18], eax', '51c9b0c 730a jae 0x51c9b18', '51c9b0e eb65 jmp 0x51c9b75', '51c9b10 660f57c0 xorpd xmm0, xmm0', '51c9b14 84c9 test cl, cl', '51c9b16 755d jne 0x51c9b75', '51c9b18 488d7c2410 lea rdi, [rsp + 0x10]', '51c9b1d 4c89f6 mov rsi, r14', '51c9b20 ff159a743101 call qword ptr [rip + 0x131749a]', '51c9b8a 4c8d7c2454 lea r15, [rsp + 0x54]', '51c9b8f 4889e6 mov rsi, rsp', '51c9b92 4c89ff mov rdi, r15', '51c9bed f20f114c2448 movsd qword ptr [rsp + 0x48], xmm1', '51c9c02 f20f5dc1 minsd xmm0, xmm1', '162a2d7 c1e904 shr ecx, 4', '162a2da 81e1ff010000 and ecx, 0x1ff', '162a2f2 0f8426010000 je 0x162a41e', '162a334 c1e904 shr ecx, 4', '162a345 0f84d3000000 je 0x162a41e', 'opt 0 matched 550 traces 8d9bd5b63d8bd240c522b80c058d69110f638df49600c432cf2f01cbfe542257', 'opt 3 matched 550 traces 8d9bd5b63d8bd240c522b80c058d69110f638df49600c432cf2f01cbfe542257', '(1, (17, 120, 1), (16, 200, 0), (17, 180, 0)) D[17, 120, 1]-[16, 200, 0] O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335', '(1, (17, 120, 1), (18, 0, 0), (17, 180, 0)) O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335', '(1, (17, 120, 1), (1, 0, 0), (17, 180, 0)) D[17, 120, 1]-[1, 0, 0] boundary', '(1, (17, 120, 1), (1, 0, 0), (1, 0, 0)) D[17, 120, 1]-[1, 0, 0] boundary', '(1, (17, 120, 1), (4294967280, 0, 0), (17, 180, 0)) D[17, 120, 1]-[4294967280, 0, 0] O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335', '(1, (17, 120, 1), (4294964944, 0, 0), (17, 180, 0)) D[17, 120, 1]-[4294964944, 0, 0] O4680682022337773637 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335', '(1, (0, 0, 0), (17, 120, 1), (17, 120, 1)) absent', '(1, (4294964944, 0, 0), (17, 120, 1), (17, 120, 1)) O0 D[17, 120, 1]-[4294964944, 0, 0] S4633641066610819072 4680682022337773637', 'rejected 0f9cc1 -> 0f92c1 61 differences (1, (17, 120, 1), (4294967280, 0, 0), (17, 180, 0)) D[17, 120, 1]-[4294967280, 0, 0] O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335 vs O0 D[17, 180, 0]-[17, 120, 1] S4633641066610678335 4633641066610678335']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if initial_mismatch_exact_mismatch(open(_exact_dir / 'initial-mismatch.txt').read().splitlines()):
    raise AssertionError('initial-mismatch.txt exact mismatch')
if offline_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
PAIR = Path("src/node115-latency-pair/lib.rs")
DATE = Path("src/node115-packed-date-difference/src/lib.rs")
RUST = ["rustc", "+1.95.0"]
digest = lambda b: hashlib.sha256(b).hexdigest()


def check(ok, label):
    if not ok:
        raise ValueError(label)


def bindings():
    with NODE.open("rb") as f:
        check(digest(f.read()) == SHA, "wrong node")
        elf = ELFFile(f)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True

        def read(va, n):
            f.seek(next(elf.address_offsets(va, n)))
            return f.read(n)

        cie = 0xca6ed8
        check(read(cie, 17).hex() == "1400000000000000017a5200017810011b", "CIE zR")
        code = {}
        for addr, start, size, count, body_hash in [
            (0xf5fbac, 0x51c9a70, 573, 143, "a426a545391855818dae5d702ed7e0001862df9cd4e40da48f4591fe53607e58"),
            (0xcbf1bc, 0x162a290, 411, 112, "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5"),
        ]:
            back, rel, span = struct.unpack("<IiI", read(addr + 4, 12))
            check((addr + 4 - back, addr + 8 + rel, span) == (cie, start, size), "FDE")
            body = read(start, size)
            ins = list(md.disasm(body, start))
            check(len(ins) == count and sum(i.size for i in ins) == size, "decode")
            check(digest(body) == body_hash, "body")
            code.update((i.address, i) for i in ins)
            print(f"FDE {addr:x} {start:x}..{start+size:x} {size} B {count} instructions {body_hash}")

        def show(i):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

        relocs = set(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
        for sites, slot, dest in [
            ([0x54446aa, 0x59ecfcf, 0x5a6f9ab], 0x64ebbc0, 0x51c9a70),
            ([0x51c9b20, 0x51c9b95], 0x64e0fc0, 0x162a290),
            ([0x51c9b84, 0x51c9c12], 0x64e1010, 0x1547530),
        ]:
            check((slot, 8, dest) in relocs, "RELATIVE")
            print(f"slot {slot:x} -> {dest:x}")
            for site in sites:
                i = next(md.disasm(read(site, 6), site))
                check(i.bytes[:2] == b'\xff\x15' and site + i.size + i.disp == slot, "xref")
                show(i)

        for i in code.values():
            if i.group(capstone.CS_GRP_JUMP):
                check(i.operands[0].imm in code and i.address + i.size in code, "edge")
            if (0x51c9a9f <= i.address < 0x51c9b26 or 0x51c9b8a <= i.address < 0x51c9b95
                    or i.address in (0x51c9bed, 0x51c9c02, 0x162a2d7, 0x162a2da,
                                     0x162a2f2, 0x162a334, 0x162a345)):
                show(i)
        check(struct.unpack("<d", read(0x458d50, 8))[0] == 1e9 and
              struct.unpack("<d", read(0x459718, 8))[0] == 60, "constants")
        check(read(0x46bcaa, 1) == b'\0' and read(0x46bcaa + 399, 1) == b'a', "year table")
        return read(0x51c9af6, 3)


def cases():
    # Years -1 and 0 only. Ordinal 0 of year 0 reaches the pre-helper edge.
    a = (17, 120, 1)
    for flag, incoming in itertools.product([0, 1, 2, 128, 256, 257, 0xffffffff], [
        (16, 200, 0), (18, 0, 0), (1, 0, 0), (32, 0, 0), a,
        (0xfffffff0, 0, 0), (0xfffff6d0, 0, 0), (17, 0, 0), (17, 0xffffffff, 0), (17, 120, 0xffffffff),
        (17, 120, 0), (17, 120, 2), (17, 59, 1_000_000_000),
    ]):
        for finish in [(17, 180, 0), (17, 180, 1), (17, 180, 2), (17, 119, 0),
                       (1, 0, 0), (32, 1, 0)]:
            yield flag, a, incoming, finish
    for date in [0, 1, 16, 0xfffff6d0]:
        yield 1, (date, 0, 0), a, a


def reference(case, signed):
    flag, a, incoming, finish = case
    trace = []

    def day(w):
        # Last day of year -1 = -146097 + 399*365 + 97 + 365.
        return ((w >> 4) & 511) - (365 if w >> 13 == 0x7ffff else 0)

    def value(l, r):
        trace.append(f"D{list(l)}-{list(r)}")
        if l[0] < 16 or r[0] < 16:
            raise ArithmeticError
        s = (day(l[0]) - day(r[0])) * 86400 + l[1] - r[1]
        s += int(l[1] > r[1] and r[2] >= 10**9) - int(l[1] < r[1] and l[2] >= 10**9)
        # Convert to a single exact integer before splitting. Negative pairs floor to +0.
        whole, rem = divmod(max(0, s * 10**9 + l[2] - r[2]), 10**9)
        return whole + rem / 1e9

    def bits(x):
        return struct.unpack("<Q", struct.pack("<d", x))[0]

    if not a[0]:
        return "absent"
    try:
        if flag & 255:
            bias = 1 << 31 if signed else 0
            earlier = ((a[0] ^ bias) < (incoming[0] ^ bias) if a[0] != incoming[0]
                       else a[1:] < incoming[1:])
            trace.append(f"O{bits(0.0 if earlier else value(a, incoming))}")
        x = value(finish, a)
        trace.append(f"S{bits(min(60, x))} {bits(x)}")
    except ArithmeticError:
        trace.append("boundary")
    return " ".join(trace)


def compare(op):
    ins = next(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(op, 0x51c9af6))
    signed = {"setl": True, "setb": False}[ins.mnemonic]
    rows = list(cases())
    data = "".join(" ".join(map(str, [flag, *a, *b, *c])) + "\n" for flag, a, b, c in rows)
    want = [reference(row, signed) for row in rows]
    with tempfile.TemporaryDirectory(dir="work") as folder:
        for opt in ("0", "3"):
            cmd = RUST + ["--edition=2021", "-C", "opt-level=" + opt, "-C", "overflow-checks=yes"]
            args = []
            for name, src in [("node115_latency_pair", PAIR), ("node115_packed_date_difference", DATE)]:
                lib = f"{folder}/lib{name}.rlib"
                subprocess.run(cmd + ["--crate-type=rlib", "--crate-name", name, src, "-o", lib], check=True)
                args.extend(["--extern", name + "=" + lib])
            exe = folder + "/probe"
            subprocess.run(cmd + [HERE / "probe.rs", *args, "-o", exe], check=True)
            raw = subprocess.check_output([exe], input=data.encode())
            got = raw.decode().splitlines()
            if got != want:
                n = next(i for i in range(len(rows)) if got[i] != want[i])
                print("mismatch", rows[n], got[n], "expected", want[n])
            check(got == want, "Rust trace mismatch")
            print("opt", opt, "matched", len(got), "traces", digest(raw))
    for n in [78, 84, 90, 94, 108, 114, 546, 549]:
        print(rows[n], got[n])
    bad = bytearray(op)
    bad[1] ^= 0x0e  # 0x9c -> 0x92
    changed = next(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(bytes(bad), 0x51c9af6))
    check(changed.mnemonic == "setb", "mutation")
    diffs = [n for n, row in enumerate(rows) if reference(row, changed.mnemonic == "setl") != got[n]]
    check(diffs and signed, "corruption undetected")
    n = diffs[0]
    print("rejected", op.hex(), "->", bad.hex(), len(diffs), "differences", rows[n],
          got[n], "vs", reference(rows[n], False))


if __name__ == "__main__":
    print("RE-001 #3906 #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(RUST + ["-V"], text=True).strip())
    for src in [PAIR, DATE]:
        print(src, digest(src.read_bytes()))
    compare(bindings())
