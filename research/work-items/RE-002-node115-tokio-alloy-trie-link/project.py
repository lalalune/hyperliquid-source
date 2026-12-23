"""Pass compiler sections and their original RELA entries through rust-lld."""
import io
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile

KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}


def readback(path, plan, expected, displacement):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    linked = displacement is not None
    assert elf["e_type"] == ("ET_EXEC" if linked else "ET_REL")
    symbols = elf.get_section_by_name(".symtab")
    result = []
    for row, source in zip(plan, expected, strict=True):
        section = elf.get_section_by_name("." + row["role"])
        base = row["start"] if linked else 0
        code = section.data()
        assert section["sh_addr"] == base and len(code) == len(source)
        rel = elf.get_section_by_name(".rela" + section.name)
        check = bytearray(source)
        for field, entry in zip(row["fields"], rel.iter_relocations(), strict=True):
            p, kind, addend = field["offset"], field["kind"], field["addend"]
            assert (entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (base+p, kind, addend)
            assert symbols.get_symbol(entry["r_info_sym"]).name == field["link_name"]
            if linked:
                # Independent audit of the linker result. This is never an input to LLD.
                relative = field["address"] + displacement + addend - base - p
                assert struct.unpack_from("<i", code, p)[0] == relative
                check[p:p+4] = code[p:p+4]
        assert check == code
        result.append(code)
    return result


def link(out, plan, sources):
    out.mkdir(parents=True, exist_ok=False)
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    version = subprocess.check_output([lld, "-flavor", "gnu", "--version"], text=True)
    assert version.startswith("LLD 22.1.2 ")
    (out / "input.bin").write_bytes(b"".join(sources))
    slots, direct = {}, {}
    for row in plan:
        for field in row["fields"]:
            addr = field["address"]
            # Internal linker-script names keep local compiler labels distinct.
            kind = field["kind"]
            name = ("slot_" if kind == 9 else "dest_") + format(addr, "x")
            field["link_name"] = name
            if kind == 9:
                assert slots.setdefault(addr, (name, field["got_value"])) == (name, field["got_value"])
            else:
                direct[addr] = name
    # Allocate the real GOT through first-use order, reserving intervening entries.
    # Dynamic imports have no link-time implementation here. They also get zero slots.
    lo, hi = min(slots), max(slots)
    asm = ['.section .order,"a"']
    definitions = []
    for index, va in enumerate(range(lo, hi + 8, 8)):
        name, value = slots.get(va, (f"reserved_{index}", 0))
        asm.append(f".long {name}@GOTPCREL")
        definitions.append(f"{name} = {value:#x};")
    offset = 0
    for row, source in zip(plan, sources, strict=True):
        role = row["role"]
        asm.extend([f'.section .{role},"ax"', f'{role}_begin:',
                    f'.incbin "input.bin",{offset},{len(source)}'])
        for f in row["fields"]:
            kind = KINDS[f["kind"]]
            asm.append(f'.reloc {role}_begin+{f["offset"]}, R_X86_64_{kind}, {f["link_name"]}{f["addend"]:+}')
        offset += len(source)
    (out / "project.s").write_text("\n".join(asm) + "\n")
    subprocess.run(["as", "--64", "project.s", "-o", "project.o"], cwd=out, check=True)
    assert readback(out / "project.o", plan, sources, None) == sources
    outputs = []
    for delta, label in [(0, "normal"), (8, "shift")]:
        script = definitions + [f"{name} = {u+delta:#x};" for u, name in direct.items()]
        script.extend(["SECTIONS {", "  .order 0x10000 : { *(.order) }"])
        for row in plan:
            name = row["role"]
            script.append(f'  .{name} {row["start"]:#x} : {{ *(.{name}) }}')
        script.extend([f"  .got {lo+delta:#x} : {{ *(.got) }}", "}"])
        (out / (label + ".ld")).write_text("\n".join(script) + "\n")
        subprocess.run([lld, "-flavor", "gnu", "--no-relax", "--emit-relocs", "--no-undefined",
                        "--build-id=none", "-e", "0", "-T", label + ".ld", "project.o", "-o", label],
                       cwd=out, check=True)
        linked = out / label
        elf = ELFFile(io.BytesIO(linked.read_bytes()))
        got = elf.get_section_by_name(".got")
        assert got["sh_addr"] == lo + delta and got["sh_size"] == hi - lo + 8
        for addr, (_, value) in slots.items():
            assert struct.unpack_from("<Q", got.data(), addr-lo)[0] == value
        outputs.append(readback(linked, plan, sources, delta))
    return outputs
