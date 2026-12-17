"""Offline RE-010 #3914. Run from repository root with Python assertions enabled."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

TARGET = Path("artifacts/node/115/hl-node")
SCAN = 0x3D2A6B0
SLOT = 0x64DF9F8
CALLER = 0x3C48B40
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_va(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    result = elf.stream.read(size)
    assert len(result) == size
    return result


def body(elf, fde, cie, start, end):
    # These two .eh_frame records use signed PC-relative 32-bit starts.
    frame = elf.get_section_by_name(".eh_frame")
    length, back, rel, size = struct.unpack("<IIiI", read_va(elf, fde, 16))
    assert frame["sh_addr"] <= cie < fde < fde + length + 4 <= frame["sh_addr"] + frame["sh_size"]
    assert fde + 4 - back == cie and fde + 8 + rel == start and start + size == end
    raw = read_va(elf, start, size)
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    edges = [(i.address, i.operands[0].imm) for i in ins.values()
             if i.group(CS_GRP_JUMP) and i.operands[0].type == CS_OP_IMM]
    assert all(dest in ins for _, dest in edges)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size}B {len(edges)} direct jumps sha256={digest(raw)}")
    return raw, ins


def target():
    sha = digest(TARGET.read_bytes())
    assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-010 #3914 node #115", sha, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_X86_64"
        raw, ins = body(elf, 0xE5959C, 0xCA6ED8, SCAN, 0x3D2A72A)
        _, caller = body(elf, 0x1244670, 0x103D604, CALLER, 0x3C49212)
        xrefs = [i.address for i in caller.values() if i.mnemonic == "call"
                 and i.operands[0].type == CS_OP_IMM and i.operands[0].imm == SCAN]
        assert xrefs == [0x3C48F04]
        assert caller[0x3C48ECD].mnemonic == "jne" and caller[0x3C48F10].mnemonic == "je"
        assert all(caller[a].operands[0].imm == 0x3C48F23 for a in (0x3C48ECD, 0x3C48F10))
        lea = caller[0x3C48F17]
        msg = lea.address + lea.size + lea.operands[1].mem.disp
        assert caller[0x3C48F1E].operands[0].imm == 0x3C48C8F
        size = caller[0x3C48C93].operands[1].imm
        diagnostic = read_va(elf, msg, size)
        assert diagnostic == b"duplicate token names not currently allowed"
        print(hex(msg), size, diagnostic.decode())
        load = ins[SCAN + 0x20]
        assert load.address + load.size + load.operands[1].mem.disp == SLOT
        rela = elf.get_section_by_name(".rela.dyn")
        entry, = [r for r in rela.iter_relocations() if r["r_offset"] == SLOT]
        assert entry["r_info_type"] == 6 and entry["r_addend"] == 0
        assert elf.get_section(rela["sh_link"]).get_symbol(entry["r_info_sym"]).name == "bcmp"
        print(f"R_X86_64_GLOB_DAT {SLOT:#x} bcmp")
        for i in [*caller.values(), *ins.values()]:
            if (0x3C48EC1 <= i.address <= 0x3C48F2A or 0x3C48C8F <= i.address <= 0x3C48C9B
                    or i.address >= SCAN):
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        return raw


def compare(obj, expected):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        section, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "has_token_name" in s.name]
        code = bytearray(section.data())
        relocs = elf.get_section_by_name(".rela" + section.name)
        r, = relocs.iter_relocations()
        off = r["r_offset"]
        assert elf.get_section(relocs["sh_link"]).get_symbol(r["r_info_sym"]).name == "bcmp"
        assert (off, r["r_info_type"], r["r_addend"]) == (0x23, 9, -4)
        assert len(code) == len(expected) == 122 and code != expected
        print("object", digest(code), "raw differences", [i for i, b in enumerate(code) if b != expected[i]])
        # R_X86_64_GOTPCREL: GOT entry address + addend - relocation place.
        struct.pack_into("<i", code, off, SLOT + r["r_addend"] - (SCAN + off))
        def differences(candidate):
            assert len(candidate) == len(code)
            return [j for j, b in enumerate(code) if b != candidate[j]]

        assert not differences(expected)
        print("bcmp GOTPCREL +0x23 resolved, 122/122 equal, no masked bytes")
        for pos, label in [(0x34, "stride"), (off, "GOT displacement")]:
            corrupt = bytearray(expected)
            corrupt[pos] ^= 1
            mismatches = differences(corrupt)
            assert mismatches == [pos]
            i = next(i for i in md.disasm(bytes(corrupt), SCAN) if i.address <= SCAN + pos < i.address + i.size)
            print(f"REJECT {label} +{pos:#x}: {i.mnemonic} {i.op_str}")


expected = target()
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as out:
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked", "-j2",
                    "--release", "--manifest-path", "src/node115-token-id/name-gate/Cargo.toml",
                    "--target-dir", out, "--lib", "--", "-Ccodegen-units=1", "--emit=obj"], check=True)
    obj, = Path(out, "release/deps").glob("node115_token_name_gate-*.o")
    compare(obj, expected)
