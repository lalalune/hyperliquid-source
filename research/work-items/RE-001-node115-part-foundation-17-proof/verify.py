"""Run from checkout root. Only the independent Rust test driver is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE address, start, exclusive end, unmasked .text digest
frames = [
    (0xcbebd8, 0x1627430, 0x1627af5, "b0d96d106489da3b8e1ac32bde6d1c218cd99589c94ac30194a3e4811a2bb5c5"),
    (0xcbec24, 0x1627b00, 0x1627bdb, "8d85dfb8ace615b3f9d93ffbbe5145e59dfd02c1282bcd7bb191babd2acff4d1"),
    (0xcbec3c, 0x1627be0, 0x1627c66, "8731a5cf91c94d5a45e9aa6ff066a0bcde666c27db8dd7642a7d8b0e17300d08"),
    (0xcbede8, 0x1628dd0, 0x1628f50, "b3af1752a511c6afcf46a5b146f78f64ab09e404c84f6f3609e298e0847180ba"),
]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check_arm(body):
    instructions = {i.address: i for i in md.disasm(body, 0x1627430)}
    pending = [0x16278e2]
    seen = set()
    calls = {}
    returns = []
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = instructions[pc]
        after = pc + i.size
        if i.mnemonic == "ret":
            returns.append(pc)
            continue
        if i.group(CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            pending.append(after)
        if i.mnemonic == "call":
            if pc == 0x1627922:
                if not (i.bytes[:2] == b"\xff\x15"):
                    raise AssertionError()
                calls[pc] = after + i.disp
            else:
                calls[pc] = i.operands[0].imm
    if calls != {0x1627922: 0x64e1b50, 0x1627934: 0x1627b00, 0x16279f2: 0x1627be0}:
        raise ValueError("unexpected ISO arm calls")
    if not (returns == [0x1627a4d]):
        raise AssertionError()
    for pc in sorted(seen):
        i = instructions[pc]
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def static():
    with target.open("rb") as stream:
        if not (hashlib.file_digest(stream, "sha256").hexdigest() == digest):
            raise AssertionError()
        print(digest, "capstone", capstone.__version__, "elftools", elftools.__version__)
        elf = ELFFile(stream)

        def read(va, size):
            stream.seek(next(elf.address_offsets(va, size)))
            b = stream.read(size)
            if not (len(b) == size):
                raise AssertionError()
            return b

        # zR CIE with DW_EH_PE_pcrel | DW_EH_PE_sdata4
        if not (read(0xca6ed8, 17).hex() == "1400000000000000017a5200017810011b"):
            raise AssertionError()
        for fde, start, end, sha in frames:
            length, cie, rel, size = struct.unpack("<IIiI", read(fde, 16))
            if not (length >= 12 and fde + 4 - cie == 0xca6ed8):
                raise AssertionError()
            if not (fde + 8 + rel == start and start + size == end):
                raise AssertionError()
            body = read(start, size)
            if not (hashlib.sha256(body).hexdigest() == sha):
                raise AssertionError()
            ins = list(md.disasm(body, start))
            if not (sum(i.size for i in ins) == size):
                raise AssertionError()
            print(f"FDE {fde:x} [{start:x},{end:x}) instructions={len(ins)}")
            if start == 0x1627430:
                check_arm(body)
                bad = bytearray(body)
                bad[0x1627924 - start] ^= 8
                try:
                    check_arm(bytes(bad))
                except ValueError as error:
                    if not (str(error) == "unexpected ISO arm calls"):
                        raise AssertionError()
                    print("rejected corrupted call displacement (+/-8)")
                else:
                    raise AssertionError("accepted corrupt xref")
            else:
                for i in ins:
                    if start != 0x1628dd0 or i.mnemonic in ("lea", "cmp", "imul", "bt", "jo") and (
                            "rip" in i.op_str or "rdi" in i.op_str or i.mnemonic != "lea"):
                        print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
        relas = elf.get_section_by_name(".rela.dyn").data()
        if not ([(info, add) for addr, info, add in struct.iter_unpack("<QQq", relas)
                if addr == 0x64e1b50] == [(8, 0x1628dd0)]):
            raise AssertionError()
        print("64e1b50 R_X86_64_RELATIVE -> 1628dd0")
        return read(0x46be3b, 400), read(0x46b995, 733)


def vectors(flags, offsets):
    # Translate the constructor, then both predicates, using target tables.
    for iso in range(-200, 200):
        f = flags[iso % 400]
        anchor = f & 7
        if anchor < 3:
            anchor += 7
        for week in range(1, 53 + ((0x406 >> f) & 1)):
            for wd in range(7):
                year = iso
                n = 7 * week + wd - anchor
                if n <= 0:
                    year -= 1
                    n += 366 - (flags[year % 400] >> 3)
                elif n > 366 - (f >> 3):
                    year += 1
                    n -= 366 - (f >> 3)
                packed = (year << 13) | (n << 4) | flags[year % 400]
                idx = (packed >> 3) & 1023
                md_word = idx + offsets[idx]
                d = n + (packed & 7)
                d -= 7 * ((d * 0x2493) >> 16)
                if not (d == wd):
                    raise AssertionError()
                sun = ((n + 12 - (d if d >= 6 else d + 7)) * 0x4925) >> 17
                mon = ((n + 6 - d) * 0x2493) >> 16
                yield f"{iso} {week} {wd} {packed} {year} {md_word >> 6} {(md_word >> 1) & 31} {n} {sun} {mon}\n"


tables = static()
Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_iso_week_date.rlib"
    exe = Path(tmp) / "check"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    subprocess.run(rust + ["--crate-name=node115_iso_week_date", "--crate-type=lib",
                           "src/node115-iso-week-date/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [packet / "check.rs", "--extern", f"node115_iso_week_date={lib}",
                           "-o", exe], check=True)
    print("ISO years -200..199", flush=True)
    subprocess.run([exe], input="".join(vectors(*tables)), text=True, check=True)
