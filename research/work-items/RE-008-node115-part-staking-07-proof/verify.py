"""Run from repository root. Read the captured ELF as data only."""
import csv
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x4375F50
CALLER = 0x3C3C260
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


def body(elf, start, end):
    with open("work/index/node-115-fde.tsv") as index:
        row = next(r for r in csv.DictReader(index, delimiter="\t")
                   if int(r["start_va"], 16) == start)
    fde = int(row["fde_va"], 16)
    cie = int(row["cie_va"], 16)
    # Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    prefix = {0xca6ed8: "1400000000000000017a5200017810011b",
              0x103d604: "1c00000000000000017a504c5200017810079b11244b051b1b"}[cie]
    check(read(elf, cie, len(prefix)//2).hex() == prefix, "CIE encoding")
    back, rel, size = struct.unpack("<IiI", read(elf, fde+4, 12))
    check(fde+4-back == cie and fde+8+rel == start and size == end-start
          and int(row["end_va"], 16) == end, "FDE range")
    code = read(elf, start, size)
    ins = {i.address: i for i in md.disasm(code, start)}
    check(sum(i.size for i in ins.values()) == size, "decode")
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            check(i.operands[0].imm in ins, "branch boundary")
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {len(ins)} instructions {sha(code)}")
    return code, ins


def compare(code, candidate):
    check(code == candidate, "raw helper mismatch")


def compiler(directory, target):
    cmd = ("cargo +1.95.0 rustc -j2 --offline --locked --manifest-path "
           "src/node115-staking/Cargo.toml --release --lib --target-dir").split()
    cmd += [directory, "--", "-Ccodegen-units=16", "-Coverflow-checks=yes", "--emit=obj"]
    print(" ".join(cmd).replace(directory, "work/<fresh>"))
    subprocess.run(cmd, check=True)
    archive, = Path(directory, "release/deps").glob("libnode115_staking-*.rlib")
    matches = []
    calls = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", archive, member])))
        for symbol in obj.get_section_by_name(".symtab").iter_symbols():
            if "insertion_sort_shift_left" not in symbol.name or symbol["st_size"] != len(target):
                continue
            idx = symbol["st_shndx"]
            section = obj.get_section(idx)
            check(symbol["st_value"] == 0 and section["sh_flags"] & 4
                  and section.data_size == len(target), "whole executable section")
            check(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                          for s in obj.iter_sections()), "helper relocation")
            matches.append((symbol.name, section.data()))
        for s in obj.iter_sections():
            if s["sh_type"] != "SHT_RELA":
                continue
            caller = obj.get_section(s["sh_info"])
            for name in ("submit_vote", "weighted_median_jail_until"):
                if "7jailing" + str(len(name)) + name not in caller.name:
                    continue
                for r in s.iter_relocations():
                    dest = obj.get_section(s["sh_link"]).get_symbol(r["r_info_sym"]).name
                    if "insertion_sort_shift_left" in dest:
                        off = r["r_offset"]
                        check(r["r_info_type"] == 4 and r["r_addend"] == -4
                              and caller.data()[off-1] == 0xe8, "PLT32 call")
                        calls[name] = dest
                        print(f"{name}+{off-1:#x} call {dest}")
    symbol, candidate = matches[0]
    check(len(matches) == 1 and len(calls) == 2 and set(calls.values()) == {symbol},
          "staking xrefs")
    compare(target, candidate)
    print("raw equal", len(candidate), sha(candidate), "masks=0 relocations=0")
    for va in (0x437602c, 0x4376085):
        damaged = bytearray(target)
        pos = va-START
        check(damaged[pos:pos+2] == b"\x0f\x83", "near jae")
        damaged[pos+1] = 0x8d  # jge
        try:
            compare(damaged, candidate)
        except ValueError as err:
            print(f"control {va:#x} jae -> jge rejected: {err}")
        else:
            raise ValueError("corrupt branch accepted")


print("RE-008 #3928 node #115", DIGEST, "capstone", capstone.__version__,
      "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with open("artifacts/node/115/hl-node", "rb") as stream:
    check(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "digest")
    stream.seek(0)
    elf = ELFFile(stream)
    _, caller = body(elf, CALLER, 0x3c3cfb1)
    target, helper = body(elf, START, 0x4376133)
    for va, expected in [(0x3c3c890, 0x3d6f520), (0x3c3cf23, START)]:
        check(caller[va].mnemonic == "call" and caller[va].operands[0].imm == expected, "xref")
    for lo, hi in [(0x3c3c890, 0x3c3c8af), (0x3c3cf0a, 0x3c3cf28),
                   (0x3c3cf42, 0x3c3cf47), (0x4375fbd, 0x4375fc8),
                   (0x4376024, 0x4376032), (0x4376080, 0x437608b)]:
        for va, i in (caller if lo < START else helper).items():
            if lo <= va < hi:
                print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
with tempfile.TemporaryDirectory(dir="work") as directory:
    compiler(directory, target)
