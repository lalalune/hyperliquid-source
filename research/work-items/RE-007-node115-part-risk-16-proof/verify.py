"""Static #115 comparison of the perpetual visitor's Vec growth dependency."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x59630A0
FINISH = 0x5963650
ERROR_SLOT = 0x64DF498
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, context):
    if not ok:
        raise ValueError(context)


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    check(len(data) == size, hex(va))
    return data


def decode(data, va):
    ins = list(MD.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), "partial decode")
    return ins


def show(ins):
    for i in ins:
        print(f"{i.address:#x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())


def fde(elf, va, cie, start, size):
    # The two digest-specific CIEs use PC-relative sdata4.
    eh = elf.get_section_by_name(".eh_frame")
    length, back, rel, extent = struct.unpack("<IIiI", read(elf, va, 16))
    check(eh["sh_addr"] <= va < va + 4 + length <= eh["sh_addr"] + eh["sh_size"], "FDE")
    check((va + 4 - back, va + 8 + rel, extent) == (cie, start, size), "extent")
    print(f"FDE {va:#x} [{start:#x},{start+size:#x})")
    return read(elf, start, size)


def target(elf):
    slots = {off: dest for off, info, dest in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data())
        if info == 8 and off in (0x64E5A28, ERROR_SLOT)}
    check(slots == {0x64E5A28: BASE, ERROR_SLOT: 0x141E264}, "relative slots")
    for off, dest in slots.items():
        print(f"RELATIVE {off:#x} -> {dest:#x}")
    for va, start, site in [(0x13A1310, 0x5A17DD0, 0x5A180C1),
                            (0x13A1364, 0x5A18190, 0x5A18481)]:
        ins = decode(fde(elf, va, 0x103D604, start, 955), start)
        n, = [k for k, i in enumerate(ins) if i.address == site]
        window = ins[n-4:n+2]
        show(window)
        check([i.mnemonic for i in window] == ["mov", "cmp", "jne", "mov", "call", "imul"]
              and window[2].operands[0].imm == site + 6
              and site + 6 + ins[n].disp == 0x64E5A28
              and ins[n+1].operands[-1].imm == 696, "visitor")
    # Prior registered placements for the two external dependencies.
    for addr, size, digest in [
        (FINISH, 233, "2f2072b8150471eda3ff36a70d029b609d17a224f93abbabb08ef5dc22659896"),
        (0x141E264, 21, "0ebfd9ba496f95eb3b50668da6bdfb6f60cdfea033bc8736545f457d87a46af0")
    ]:
        check(hashlib.sha256(read(elf, addr, size)).hexdigest() == digest, "callee")
        print(f"callee {addr:#x} {digest}")
    show(decode(read(elf, FINISH + 20, 38), FINISH + 20))
    body = fde(elf, 0xFBB160, 0xCA6ED8, BASE, 100)
    ins = decode(body, BASE)
    show(ins)
    edges = [(i.address-BASE, i.mnemonic) for i in ins
             if i.group(capstone.CS_GRP_JUMP) or i.mnemonic in ("call", "ret")]
    check(edges == [(53, "call"), (62, "je"), (83, "ret"), (94, "call")], edges)
    by = {i.address-BASE: i for i in ins}
    check(by[62].operands[0].imm == BASE+84 and by[53].operands[0].imm == FINISH
          and BASE+100+by[94].disp == ERROR_SLOT, "growth CFG")
    return body


def relocations(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym


def place(obj, wrapper, base):
    # Select by Rust caller relocation before looking at any target code.
    caller, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN6layout" + wrapper)]
    grow, = [sym for _, _, _, sym in relocations(obj, caller) if "8grow_one" in sym.name]
    section = obj.get_section(grow["st_shndx"])
    data = bytearray(section.data())
    check(grow["st_value"] == 0 and grow["st_size"] == len(data) == 100, grow.name)
    original = bytes(data)
    print(wrapper, grow.name, "object", data.hex())
    records = list(relocations(obj, section))
    check([(o, t, a) for o, t, a, _ in records] == [(54, 4, -4), (96, 9, -4)], "RELA")
    for offset, kind, addend, symbol in records:
        name = symbol.name or obj.get_section(symbol["st_shndx"]).name
        dest, expected = (FINISH, "11finish_grow") if kind == 4 else (ERROR_SLOT, "12handle_error")
        check(expected in name, name)
        print(offset, kind, name, addend, hex(dest))
        struct.pack_into("<i", data, offset, dest + addend - (base + offset))
    print("placed", data.hex())
    return original, bytes(data)


def compare(label, actual, expected, offsets):
    diff = [k for k, (a, b) in enumerate(zip(actual, expected, strict=True)) if a != b]
    print(label, "equal", len(actual)-len(diff), "/", len(actual), "differences", diff)
    check(diff == offsets, label)


def main():
    print("RE-007 #3916 part-risk-16", DIGEST, "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp) / "layout.o"
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "-O",
                        "-Cllvm-args=-inline-threshold=100", "--emit=obj",
                        HERE / "layout.rs", "-o", path], check=True)
        with path.open("rb") as f:
            obj = ELFFile(f)
            original, built = place(obj, "9perpetual", BASE)
            _, swapped = place(obj, "4spot", BASE)
    with NODE.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == DIGEST, "node digest")
        actual = target(ELFFile(f))
    print("target", actual.hex(), hashlib.sha256(actual).hexdigest())
    compare("before placement", original, actual, [54, 55, 96, 97, 98])
    compare("perpetual", built, actual, [])
    compare("wrong venue", swapped, actual, [46])
    corrupt = bytearray(actual)
    corrupt[63] ^= 1
    compare("corrupt branch displacement", built, corrupt, [63])


if __name__ == "__main__":
    main()
