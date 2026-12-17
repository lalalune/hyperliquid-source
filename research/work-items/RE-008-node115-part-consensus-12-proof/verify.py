"""RE-008 #3926. Run with python3 -B from the repository root."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

if not __debug__:
    raise SystemExit("Assertions required")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3926 node #115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
sections, index = unwind_index(data)
_, records = eh_frame_records(data, sections)
starts = {(r["start"], r["fde"]) for r in index}
bounds = {r["start"]: r["end"] for r in records if (r["start"], r["fde"]) in starts}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in [(0x2af6580, 0x2af714c), (0x22bad90, 0x22baf8e),
                   (0x4f3cef0, 0x4f3d036), (0x4f67a40, 0x4f68123),
                   (0x4e775f0, 0x4e77ba7), (0x1cdcdb0, 0x1cdd5f9)]:
    assert bounds[start] == end
    body = {i.address: i for i in md.disasm(read_va(data, start, end-start), start)}
    assert sum(i.size for i in body.values()) == end-start
    edges = [i.operands[0].imm for i in body.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert all(t in body for t in edges if start <= t < end)
    print(f"FDE {start:x}..{end:x} direct branches {len(edges)}")
    ins.update(body)


def check(i, op):
    assert i.mnemonic + " " + i.op_str == op, (hex(i.address), i.mnemonic, i.op_str, op)


def observe(addr, op):
    check(ins[addr], op)
    print(f"{addr:x} {ins[addr].bytes.hex()} {op}")


def section(name):
    s = next(s for s in sections if s["name"] == name)
    return data[s["offset"]:s["offset"] + s["size"]]


rels = {a: (info, add) for a, info, add in struct.iter_unpack("<QQq", section(".rela.dyn"))}


def indirect(addr, dest):
    i = ins[addr]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = addr + i.size + i.disp
    info, add = rels[slot]
    if isinstance(dest, int):
        assert (info, add) == (8, dest)
    else:
        assert info & 0xffffffff == 6
        offset = struct.unpack_from("<I", section(".dynsym"), 24*(info >> 32))[0]
        assert section(".dynstr")[offset:].split(b"\0", 1)[0].decode() == dest
    print(f"{addr:x} {i.bytes.hex()} call [{slot:x}] ->", hex(dest) if isinstance(dest, int) else dest)


for site in (0x2af67ea, 0x2af694d, 0x2af6dd9):
    observe(site, "call 0x22bad90")
for addr, op in [
    (0x22bae2d, "call 0x2506ac0"), (0x22bae3c, "mov r15, qword ptr [rsp + 0x20]"),
    (0x22bae4e, "jne 0x22baf0d"), (0x22baf0d, "cmp r15, 0x15"),
    (0x22baf11, "jae 0x22baf3f"), (0x22baf23, "call 0x26c8910"),
    (0x22baf28, "jmp 0x22bae54"), (0x22baf44, "mov rdi, r14"),
    (0x22baf47, "mov rsi, r15"), (0x22baf50, "jmp 0x22bae54"),
    (0x22baebf, "call 0x1cdcdb0"), (0x1cdd003, "pcmpeqb xmm0, xmmword ptr [rsp]"),
    (0x1cdd008, "pcmpeqb xmm2, xmm1"), (0x1cdd014, "cmp edx, 0xffff"),
    (0x1cdd01a, "jne 0x1cdd048"), (0x1cdd01c, "lea rdx, [rcx + 0x14]"),
    (0x4f3cf30, "cmp rbx, 0xcd"), (0x4f3cf37, "jae 0x4f3cf46"),
    (0x4f3cf3e, "mov r12d, 0xcc"), (0x4f3cf46, "mov ecx, 0x14"),
    (0x4f3cf9f, "cmp rsi, 0x41"), (0x4f3cfa3, "setb r8b"),
    (0x4f3cfb0, "call 0x4f67a40"), (0x4f67c02, "lea rdi, [r12 + 0x14]"),
    (0x4f67c07, "mov edx, 0x14"), (0x4f67c0c, "mov rsi, r12"),
    (0x4f67c17, "jns 0x4f67c54"), (0x4e77741, "mov edx, 0x14"),
    (0x4f67fe9, "mov edx, 0x14"), (0x4f68001, "cmovns rbx, r15"),
]:
    observe(addr, op)
indirect(0x22baf4a, 0x4f3cef0)
indirect(0x4f67bcb, 0x4e775f0)
for site in (0x4f67c0f, 0x4e77750, 0x4f67ff4):
    indirect(site, "memcmp")

for addr, expected in [(0x22baf0d, "cmp r15, 0x15"), (0x4f67fe9, "mov edx, 0x14")]:
    changed = bytearray(ins[addr].bytes)
    changed[-1 if addr == 0x22baf0d else 1] ^= 1
    bad = next(md.disasm(bytes(changed), addr))
    try:
        check(bad, expected)
    except AssertionError:
        print(f"rejected {addr:x} {changed.hex()} {bad.mnemonic} {bad.op_str}")
    else:
        raise AssertionError("accepted mutation")

with tempfile.TemporaryDirectory(dir="work") as tmp:
    cmd = ["cargo", "+1.95.0", "rustc", "-j2", "--locked", "--offline", "--release",
           "--manifest-path", "src/node115-execution-order/Cargo.toml", "--lib",
           "--target-dir", tmp, "--", "--emit=obj"]
    subprocess.run(cmd, check=True)
    obj, = Path(tmp, "release/deps").glob("*.o")
    with obj.open("rb") as f:
        elf = ELFFile(f)

        def unit(fragment):
            sec, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and fragment in s.name]
            reloc = elf.get_section_by_name(".rela" + sec.name)
            sym = elf.get_section(reloc["sh_link"])
            refs = {r["r_offset"]: sym.get_symbol(r["r_info_sym"]).name or
                    elf.get_section(sym.get_symbol(r["r_info_sym"])["st_shndx"]).name
                    for r in reloc.iter_relocations()}
            return sec.data(), refs

        _, projection = unit("19nested_history_keys")
        wrapper, dispatch = unit("11stable_sort")
        main, calls = unit("14driftsort_main")
        drift, inner = unit("5drift4sort")
        quick, _ = unit("9quicksort9quicksort")
        assert any("11stable_sort" in name for name in projection.values())
        assert "insertion_sort_shift_left" in dispatch[0xd] and "driftsort_main" in dispatch[0x19]
        assert "5drift4sort" in calls[0xff] and inner[0x436] == "memcmp"
        assert any("9quicksort9quicksort" in name for name in inner.values())
        for code, offset, op in [(wrapper, 7, "cmp rsi, 0x15"), (wrapper, 11, "jb 0x11"),
                                 (main, 0x51, "cmp r13, 0xcd"), (main, 0x58, "jae 0x6c"),
                                 (main, 0xf0, "cmp rsi, 0x41"), (main, 0xf4, "setb r8b")]:
            check(next(md.disasm(code[offset:], offset)), op)
            print(f"Rust +{offset:x} {op}")
        print("Rust vs target lengths main/drift/quick", [len(main), len(drift), len(quick)], [326, 1763, 1463])
        native = read_va(data, 0x4f67fe0, 0x33)
        local = drift[0x420:0x453]
        assert local[22:26] == bytes(4)
        assert native[:22] == local[:22] and native[26:] == local[26:]
        print("merge target", native.hex())
        print("merge object", local.hex())
        print("47/47 unmasked bytes equal, excluded memcmp disp32 +22..25")
