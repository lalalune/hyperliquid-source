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
            print(f"FDE {addr:x} {start:x}..{start+size:x} {size} B {count} instructions {body_hash}", flush=True)

        def show(i):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}", flush=True)

        relocs = set(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
        for sites, slot, dest in [
            ([0x54446aa, 0x59ecfcf, 0x5a6f9ab], 0x64ebbc0, 0x51c9a70),
            ([0x51c9b20, 0x51c9b95], 0x64e0fc0, 0x162a290),
            ([0x51c9b84, 0x51c9c12], 0x64e1010, 0x1547530),
        ]:
            check((slot, 8, dest) in relocs, "RELATIVE")
            print(f"slot {slot:x} -> {dest:x}", flush=True)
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
                print("mismatch", rows[n], got[n], "expected", want[n], flush=True)
            check(got == want, "Rust trace mismatch")
            print("opt", opt, "matched", len(got), "traces", digest(raw), flush=True)
    for n in [78, 84, 90, 94, 108, 114, 546, 549]:
        print(rows[n], got[n], flush=True)
    bad = bytearray(op)
    bad[1] ^= 0x0e  # 0x9c -> 0x92
    changed = next(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(bytes(bad), 0x51c9af6))
    check(changed.mnemonic == "setb", "mutation")
    diffs = [n for n, row in enumerate(rows) if reference(row, changed.mnemonic == "setl") != got[n]]
    check(diffs and signed, "corruption undetected")
    n = diffs[0]
    print("rejected", op.hex(), "->", bad.hex(), len(diffs), "differences", rows[n],
          got[n], "vs", reference(rows[n], False), flush=True)


if __name__ == "__main__":
    print("RE-001 #3906 #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__, flush=True)
    print(subprocess.check_output(RUST + ["-V"], text=True).strip(), flush=True)
    for src in [PAIR, DATE]:
        print(src, digest(src.read_bytes()), flush=True)
    compare(bindings())
