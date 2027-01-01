"""Offline RE-009 drain comparison. Run from the repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x5afa030
# Offset to disp32, relocation kind, symbol fragment, assumed link placement.
EDGES = [
    (0x71, 4, "6layout4scan17h", 0x4de0540),
    (0xfe, 4, "6layout7release17h", 0x5b0d830),
    (0x16a, 4, "6layout7release17h", 0x5b0d830),
    (0x19c, 9, "memmove", 0x64df568),
    (0x1ac, 4, "drop_in_place$LT$alloc..vec..Vec$LT$layout..Row", 0x5b10e60),
    (0x1b4, 4, "_Unwind_Resume", 0x63f0a50),
    (0x1ba, 9, "panic_in_cleanup", 0x64df4c0),
]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target():
    with TARGET.open("rb") as stream:
        check(sha(stream.read()) == SHA, "wrong #115")
        print("RE-009 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(stream)
        dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False, follow_links=False)
        eh = dwarf.eh_frame_sec
        frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, True)
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        md.detail = True

        def read(addr, size):
            stream.seek(next(elf.address_offsets(addr, size)))
            data = stream.read(size)
            check(len(data) == size, "short read")
            return data

        def body(record, start, size):
            fde = frames._parse_entry_at(record - eh.address)
            check((fde["initial_location"], fde["address_range"]) == (start, size), "FDE")
            data = read(start, size)
            code = {i.address: i for i in md.disasm(data, start)}
            check(sum(i.size for i in code.values()) == size, "incomplete decode")
            print(f"FDE {record:#x} {start:#x}+{size} instructions={len(code)}")
            return fde, data, code

        def expect(code, addr, op, args):
            i = code[addr]
            check((i.mnemonic, i.op_str) == (op, args), hex(addr))
            print(f"{addr:x} {i.bytes.hex()} {op} {args}")

        _, _, caller = body(0x1353090, 0x54897e0, 12544)
        expect(caller, 0x548bf2d, "lea", "rsi, [r12 + 0x3e50]")
        expect(caller, 0x548bf4b, "call", hex(BASE))
        _, _, cleanup = body(0x13b4964, 0x5b10e60, 172)
        expect(cleanup, 0x5b10e86, "lea", "r12, [rdi + 0x68]")
        expect(cleanup, 0x5b10e8d, "call", "0x5b0d830")
        fde, data, code = body(0x13b2848, BASE, 446)
        check(fde.lsda_pointer == 0x3f1098, "LSDA")
        lsda = read(fde.lsda_pointer, 44)
        # Call-site table uses ULEB128. Decode the cleanup roots.
        check(lsda[:5] == bytes.fromhex("ff9b250121"), "LSDA encoding")
        table = iter(lsda[5:38])

        def uleb():
            value = shift = 0
            while True:
                b = next(table)
                value |= (b & 127) << shift
                if b < 128:
                    return value
                shift += 7

        sites = [tuple(uleb() for _ in range(4)) for _ in range(6)]
        check(list(table) == [], "extra sites")
        pads = [s for s in sites if s[2]]
        check(pads == [(253, 5, 378, 0), (361, 5, 383, 0), (424, 8, 440, 1)], "pads")
        todo = [BASE] + [BASE + s[2] for s in pads]
        seen = set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = code[pc]
            if i.group(cs.CS_GRP_JUMP):
                check(i.operands[0].type == cs.CS_OP_IMM, "indirect branch")
                todo.append(i.operands[0].imm)
            if i.mnemonic not in ("ret", "jmp") and pc not in (0x5afa1e3, 0x5afa1e8):
                todo.append(pc + i.size)
        check(seen == set(code), "unreached instructions")
        print("CFG reached", len(seen), "LSDA", lsda.hex(), "pads", pads)
        for addr in [0x5afa04e, 0x5afa054, 0x5afa0b7, 0x5afa0bf, 0x5afa0c7,
                     0x5afa0f0, 0x5afa138, 0x5afa18e, 0x5afa1a0, 0x5afa1c6]:
            i = code[addr]
            print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        calls = [i for i in code.values() if i.mnemonic == "call"]
        check(len(calls) == len(EDGES), "calls")
        for i, (offset, kind, _, dest) in zip(calls, EDGES):
            check(i.address + i.size - 4 == BASE + offset, "field")
            args = hex(dest) if kind == 4 else f"qword ptr [rip + {dest-i.address-i.size:#x}]"
            expect(code, i.address, "call", args)
        reloc = subprocess.check_output(["readelf", "-rW", TARGET], text=True)
        for slot, name in [(0x64df568, "memmove@"), (0x64ee178, "_Unwind_Resume@"),
                           (0x64df4c0, "1680cab")]:
            line, = [x for x in reloc.splitlines() if x.startswith(f"{slot:016x} ")]
            check(name in line, "GOT binding")
            print(line.strip())
        check(read(0x63f0a50, 6) == bytes.fromhex("ff2522d70f00"), "resume PLT")
        expect(body(0xcc305c, 0x1680cab, 20)[2], 0x1680caf, "lea",
               f"rdi, [rip - {0x1680cb6 - 0x46e9bd:#x}]")
        check(read(0x46e9bd, 36) == b"panic in a destructor during cleanup", "panic")
        return data, lsda


def compare(obj, expected, lsda, log=print):
    raw = obj.get_section_by_name(".text.drain").data()
    log("unlinked", raw.hex())
    check(obj.get_section_by_name(".gcc_except_table.drain").data() == lsda, "exception table")
    rel = obj.get_section_by_name(".rela.text.drain")
    syms = obj.get_section(rel["sh_link"])
    check(rel.num_relocations() == len(EDGES), "relocation count")
    linked = bytearray(raw)
    for r, (off, kind, token, dest) in zip(rel.iter_relocations(), EDGES):
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        check(token in name and (r["r_offset"], r["r_info_type"], r["r_addend"]) ==
              (off, kind, -4), name)
        check(raw[off:off+4] == bytes(4), "nonzero addend field")
        log(f"+{off:x} type={kind} {token} -> {dest:#x}")
        struct.pack_into("<i", linked, off, dest + r["r_addend"] - (BASE + off))
    check(linked == expected, "relocated text mismatch")
    log("raw equal", sum(x == y for x, y in zip(raw, expected)),
          "nonrelocation 418/418 linked 446/446", sha(linked), "LSDA 44/44")


def corrupt(path, obj, expected, lsda):
    # Corrupt the compiler object before parsing and rerun the positive check.
    raw = bytearray(path.read_bytes())
    for section, index, reason in [
        (".text.drain", 0xc3, "relocated text mismatch"),  # first row displacement
        (".text.drain", 0x71, "nonzero addend field"),
        (".gcc_except_table.drain", 14, "exception table"),
    ]:
        pos = obj.get_section_by_name(section)["sh_offset"] + index
        raw[pos] ^= 1
        try:
            compare(ELFFile(io.BytesIO(raw)), expected, lsda, lambda *args: None)
        except ValueError as error:
            check(str(error) == reason, str(error))
            print(f"rejected {section}+{index:#x}: {error}")
        else:
            raise ValueError("accepted corrupt object")
        raw[pos] ^= 1


def main():
    data, lsda = target()
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-Vv"], text=True).strip())
    source = HERE / "layout.rs"
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        common = rust + ["--edition=2024", "-O", "-Coverflow-checks=yes", str(source)]
        subprocess.run(common + ["--test", "-o", out / "tests"], check=True)
        subprocess.run([out / "tests"], check=True)
        subprocess.run(common + ["-Clto=thin", "-Csave-temps=yes", "--emit=obj",
                                  "--out-dir", out], check=True)
        objects = []
        for path in sorted(out.glob("layout.layout.*.rcgu.o")):
            with path.open("rb") as stream:
                obj = ELFFile(stream)
                if obj.get_section_by_name(".text.drain"):
                    compare(obj, data, lsda)
                    corrupt(path, obj, data, lsda)
                    objects.append(path)
        check(len(objects) == 1, "expected one drain object")


if __name__ == "__main__":
    main()
