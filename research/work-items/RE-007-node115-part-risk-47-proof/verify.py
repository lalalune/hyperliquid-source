"""Compare an independently built OutcomeEntry serializer with one #115 FDE."""
import hashlib
import re
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3c033f0
OUT = Path("work/build47out")
COMMON = ["-j2", "--locked", "--offline", "--release", "--manifest-path",
          "src/node115-risk-question-entry/Cargo.toml", "--target-dir", str(OUT)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def cargo(action, *extra):
    cmd = ["cargo", "+1.95.0", action, *COMMON, *extra]
    print(*cmd)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode:
        sys.exit(result.stderr + result.stdout)
    print(result.stdout.strip())


def extract():
    found = []
    for obj in sorted((OUT / "release/deps").glob("risk_question_entry-*.risk_question_entry.*.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                if not (section.name.startswith(".text.") and
                        "risk_question_entry..OutcomeEntry$GT$9serialize" in section.name):
                    continue
                rel = elf.get_section_by_name(".rela" + section.name)
                syms = elf.get_section(rel["sh_link"])
                symbol, = syms.get_symbol_by_name(section.name[6:])
                assert symbol["st_value"] == 0 and symbol["st_size"] == section.data_size
                fields = {}
                for r in rel.iter_relocations():
                    off, kind = r["r_offset"], r["r_info_type"]
                    assert r["r_addend"] == -4 and kind in (2, 4, 9)
                    sym = syms.get_symbol(r["r_info_sym"])
                    fields[off] = (kind, sym.name)
                found.append((section.data(), fields))
    result, = found
    return result


def read_va(elf, va, size):
    off, = elf.address_offsets(va, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


def extent(elf, addr, fde, size):
    # CIE zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4
    length, back, delta, span = struct.unpack("<IIiI", read_va(elf, fde, 16))
    assert length >= 13 and fde + 4 - back == 0xca6ed8
    assert read_va(elf, fde + 4 - back + 8, 9).hex() == "017a5200017810011b"
    assert fde + 8 + delta == addr and span == size
    data = read_va(elf, addr, span)
    ins = list(MD.disasm(data, addr))
    assert sum(i.size for i in ins) == span
    starts = {i.address for i in ins}
    jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts for i in jumps)
    print(f"FDE {fde:#x} [{addr:#x},{addr+span:#x}) {span} bytes {len(ins)} instructions {len(jumps)} local jumps")
    return data, ins


def references(code):
    refs = {}
    for i in MD.disasm(code, START):
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            assert i.imm_size == 4
            refs[i.address - START + i.imm_offset] = (4, i.operands[0].imm)
        elif cs.x86.X86_REG_RIP in i.regs_access()[0]:
            assert i.disp_size == 4
            refs[i.address - START + i.disp_offset] = (
                2 if i.mnemonic == "lea" else 9, i.address + i.size + i.disp)
    return refs


def compare(code, built, fields, expected):
    if len(code) != len(built) or references(code) != expected:
        return False
    masked = {off + j for off in fields for j in range(4)}
    return all(a == b or i in masked for i, (a, b) in enumerate(zip(code, built)))


def stable_record(record):
    # Preserve homonyms and repeated-symbol relationships while assigning
    # compiler-generated suffixes ordinal names in relocation order.
    names = {}

    def replace(match):
        v = match.group()
        return names.setdefault(v, f"<id{len(names)}>")

    def symbol(value):
        return re.sub(r"(?<=anon\.)[a-f0-9]{32}(?=\.)|(?<=17h)[a-f0-9]{16}(?=E)|"
                      r"(?<=\.llvm\.)[0-9]+$", replace, value)

    rows = [dict(row, symbol=symbol(row["symbol"])) for row in record["relocations"]]
    return dict(record, relocations=rows)


def main():
    if not __debug__:
        sys.exit("Assertions required")
    with TARGET.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
        stream.seek(0)
        elf = ELFFile(stream)
        print("RE-007 #3916 risk #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        _, caller = extent(elf, 0x465cac0, 0xeef488, 1753)
        data, ins = extent(elf, START, 0xe50004, 678)
        assert [i.address for i in caller if i.mnemonic == "call" and
                i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == START] == [0x465cdfc]
        for i in caller + ins:
            if i.address in (0x465cc95, 0x465cd0c, 0x465cdfc, 0x3c034a9, 0x3c034d7) or (
                    i.address < START + 678 and i.mnemonic == "call"):
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        expected = references(data)
        for off, literal in [(0x57, b"o"), (0xc3, b"f"), (0xf1, b"d"), (0x14b, b"\n")]:
            assert read_va(elf, expected[off][1], 1) == literal
            print(hex(expected[off][1]), repr(literal))
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    cargo("rustc", "--bin", "risk_question_entry", "--", "-C", "save-temps")
    built, fields = extract()
    assert {o: k for o, (k, _) in fields.items()} == {o: k for o, (k, _) in expected.items()}
    assert all(built[o:o+4] == bytes(4) for o in fields)
    assert "OutcomeSpec" in fields[0xa7][1] and expected[0xa7][1] == 0x3c050b0
    # Relocation masks alone cannot distinguish renamed one-byte keys.
    with (OUT / "release/risk_question_entry").open("rb") as stream:
        elf = ELFFile(stream)
        symbol, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if "risk_question_entry..OutcomeEntry$GT$9serialize" in s.name]
        base = symbol["st_value"]
        linked = read_va(elf, base, symbol["st_size"])
        refs = references(linked)
        for off, literal in [(0x57, b"o"), (0xc3, b"f"), (0xf1, b"d"), (0x14b, b"\n")]:
            assert read_va(elf, refs[off][1] + base - START, 1) == literal
        print("linked Rust key bytes and newline verified")
    assert compare(data, built, fields, expected)
    print("raw equal", sum(a == b for a, b in zip(data, built)), "of", len(data),
          "relocations", len(fields), "unmasked differences 0")
    for off, old, new in [(0xbc, 0xa8, 0x90), (0xa7, 0x15, 0x14)]:
        corrupt = bytearray(data)
        assert corrupt[off] == old
        corrupt[off] = new
        assert not compare(corrupt, built, fields, expected)
        print(f"rejected target +{off:#x} {old:#x}->{new:#x}")
    cargo("test", "--test", "outcome_entry")
    record = dict(start=hex(START), sha256=SHA, body_hex=built.hex(),
                  relocations=[dict(offset=o, type=k, symbol=s, target=hex(expected[o][1]))
                               for o, (k, s) in sorted(fields.items())])
    path = PACKET / "candidate.json"
    if sys.argv[1:] == ["--record"]:
        path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    expected = stable_record(json.loads(path.read_text()))
    assert expected == stable_record(record)
    damaged = json.loads(json.dumps(record, sort_keys=True))
    damaged["relocations"][0]["symbol"] += "_foreign"
    assert expected != stable_record(damaged)


if __name__ == "__main__":
    main()
