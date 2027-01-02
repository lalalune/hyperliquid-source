"""RE-005 static replay. Run through build.sh at repository root."""
import csv
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
blob = bytearray(target.read_bytes())
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
size, write = 0x581dc30, 0x581d360
word = 0x5821f30
slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
text = elf.get_section_by_name(".text")
assert text["sh_addr"] - text["sh_offset"] == 4096
for name in [".eh_frame", ".rodata", ".gcc_except_table"]:
    sec = elf.get_section_by_name(name)
    assert sec["sh_addr"] == sec["sh_offset"]


def u(pos):
    return struct.unpack_from("<I", blob, pos)[0]


def rel(pos):
    return pos + struct.unpack_from("<i", blob, pos)[0]


def decode(data, addr=0):
    ins = list(md.disasm(bytes(data), addr))
    assert ins[-1].address + ins[-1].size == addr + len(data)
    return ins


header = 0x58235d0
owners = {header: 0x4e454e0}
reserve = 0x5963a10
needed = {header, owners[header], size, write, word, reserve, 0x5823480,
          0x4fb5ce0, 0x5963650, *slots.values()}
fde = {}
with open("work/index/node-115-fde.tsv") as stream:
    for row in csv.DictReader(stream, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in needed:
            continue
        f = int(row["fde_va"], 16)
        cie = f + 4 - u(f + 4)
        assert cie == int(row["cie_va"], 16) and u(cie + 4) == 0
        assert rel(f + 8) == a and a + u(f + 12) == int(row["end_va"], 16)
        if a in owners:
            assert blob[cie+8:cie+14] == b"\x01zPLR\0"
            assert blob[f + 16] == 4 and rel(f + 17) == int(row["lsda_va"], 16)
        fde[a] = f
assert needed == fde.keys()


def body(a):
    return blob[a-4096:a-4096+u(fde[a]+12)]


def rip(i):
    return i.address + i.size + i.disp


def calls(ins):
    return [i for i in ins if i.mnemonic == "call"]


def dest(i):
    return i.operands[0].imm if i.operands[0].type == cs.CS_OP_IMM else rip(i)


def consumers(a):
    ins = decode(body(owners[a]), owners[a])
    sites = []
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and dest(i) == a:
            assert [j.op_str for j in ins[k-3:k]] == ["rdi, rbx", "rsi, r15", "edx, edx"]
            sites.append(i.address)
    assert sites == [owners[a]+0x93, owners[a]+0x135]
    print(hex(owners[a]), "->", hex(a), "sites", *map(hex, sites))


def cfg(ins):
    index = {i.address: k for k, i in enumerate(ins)}
    return [(k, i.mnemonic, index[i.operands[0].imm]) for k, i in enumerate(ins)
            if i.group(cs.CS_GRP_JUMP)]


def lsda(data, ins):
    assert data[:3] == b'\xff\xff\x01'
    end = 4 + data[3]
    p = 4

    def leb():
        nonlocal p
        n = shift = 0
        while True:
            x = data[p]
            p += 1
            n |= (x & 127) << shift
            if x < 128:
                return n
            shift += 7

    idx = {i.address: k for k, i in enumerate(ins)}
    result = []
    while p < end:
        start, length, landing, action = leb(), leb(), leb(), leb()
        assert not action
        if landing:
            result.append(([idx[i.address] for i in calls(ins)
                            if start <= i.address < start+length], idx[landing]))
    assert p == end and result
    return result

for slot, addr in slots.items():
    assert any(v == slot and typ == 8 and add == addr for v, typ, add in
               struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
assert rel(0x63f0a52-4096)+4096+4 == 0x64ee178
plt = elf.get_section_by_name(".rela.plt")
assert any(r["r_offset"] == 0x64ee178 and elf.get_section(plt["sh_link"]).get_symbol(
    r["r_info_sym"]).name == "_Unwind_Resume" for r in plt.iter_relocations())
objfile, = Path(sys.argv[1]).glob("wire.wire*.rcgu.o")
obj = ELFFile(objfile.open("rb"))


def fast_path():
    ins = decode(body(word), word)
    assert [i.op_str for i in ins[4:7]] == ["ebx, dword ptr [rsi]", "ebx, 0xfb", "0x5821f5c"]
    assert ins[6].mnemonic == "jae"
    assert [i.op_str for i in ins[7:14]] == [
        "rsi, qword ptr [rdx + 0x20]", "qword ptr [rdx + 0x10], rsi", "0x5821fe0",
        "rcx, qword ptr [rdx + 0x18]", "byte ptr [rcx + rsi], bl", "rsi", "0x5821fcf"]
    assert [i.mnemonic for i in ins[7:14]] == ["mov","cmp","je","mov","mov","inc","jmp"]
    tail = {i.address: i.op_str for i in ins}
    assert tail[0x5821fcf] == "qword ptr [rdx + 0x20], rsi"
    assert tail[0x5821fd3] == "qword ptr [rax], 8"
    assert [i.op_str for i in decode(body(header)) if i.mnemonic == "test" and "bpl" in i.op_str] == ["bpl, bpl"]


fast_path()

def at(a):
    ins = decode(body(a), a)
    if len({i.address for i in ins}) != len(ins):
        raise ValueError("at duplicate instruction address")
    return {i.address: i for i in ins}


def incoming():
    sites = [text["sh_addr"] + m.start() for m in re.finditer(b'\xe8', text.data())
             if rel(text["sh_offset"] + m.start() + 1) + 4100 == header]
    assert sites == [0x4e45573, 0x4e45615]
    consumers(header)
    assert at(owners[header])[0x4e454ef].op_str == "r15, qword ptr [rsi]"


incoming()
for a in sorted(needed):
    print("FDE", hex(fde[a]), hex(a), len(body(a)), hashlib.sha256(body(a)).hexdigest())

# Use disjoint FDEs as witnesses. Never read a displacement from either compared body.
def edge(a, site):
    i = at(a)[site]
    assert i.mnemonic == "call"
    print("witness", hex(site), "->", hex(dest(i)))
    return dest(i)


symbols = dict(zip(["_rjem_malloc", "handle_error", "_rjem_sdallocx", "_Unwind_Resume"],
                   [edge(0x5823480, v) for v in (0x58234da, 0x58234ed, 0x5823585, 0x58235c2)]))
assert list(symbols.values()) == [0x64df480, 0x64df498, 0x64df4a0, 0x63f0a50]
symbols["wire4word"] = edge(0x4fb5ce0, 0x4fb5d15)
symbols["do_reserve_and_handle"] = edge(write, 0x581da9a)
assert symbols["wire4word"] == word and symbols["do_reserve_and_handle"] == reserve
assert [dest(i) for i in calls(list(at(reserve).values()))] == [0x64df498, 0x5963650, 0x64df498]
for slot, target_va in slots.items():
    print("RELATIVE", hex(slot), "->", hex(target_va))
constants = {}
for value, site in enumerate([0x581dc72, 0x581df4f]):
    i = at(size)[site]
    assert i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip")
    assert u(rip(i)) == value
    constants[value] = rip(i)
    print("constant", value, hex(site), "->", hex(rip(i)))

syms = obj.get_section_by_name(".symtab")


def symbol(r):
    s = syms.get_symbol(r["r_info_sym"])
    return s.name or obj.get_section(s["st_shndx"]).name


def check_body(a, placed):
    assert placed == body(a), f"body mismatch at {a:#x}"


registration = {}


def compare(a, name, count):
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and name in s.name]
    rebuilt = sec.data()
    assert len(rebuilt) == len(body(a)) == count
    print(sec.name, "unplaced", hashlib.sha256(rebuilt).hexdigest(), rebuilt.hex())
    if a == header:
        registration.update(start=a, end=a+count, length=count,
                            unplaced_body_sha256=hashlib.sha256(rebuilt).hexdigest(),
                            relocations=[])
    placed = bytearray(rebuilt)
    fields = {i.address+i.size-4: i for i in decode(rebuilt) if i.mnemonic in ("call", "lea")}
    reloc = list(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
    assert len(reloc) == (10 if a == header else 5)
    for r in reloc:
        off, typ, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        ins = fields.pop(off)
        assert placed[off:off+4] == bytes(4) and add == -4
        if typ == 2:
            assert ins.mnemonic == "lea" and symbol(r).startswith(".Lanon")
            s = syms.get_symbol(r["r_info_sym"])
            val, = struct.unpack_from("<I", obj.get_section(s["st_shndx"]).data(), s["st_value"])
            va = constants[val]
        else:
            va, = [v for k, v in symbols.items() if k in symbol(r)]
            assert ins.mnemonic == "call" and typ == (9 if va in slots else 4)
        kind = {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[typ]
        print(hex(off), kind, add, symbol(r), "->", hex(va))
        if a == header:
            registration["relocations"].append({
                "offset": off, "type": kind, "addend": add,
                "symbol": symbol(r), "destination": va,
            })
        struct.pack_into("<i", placed, off, va + add - (a + off))
    check_body(a, placed)
    ins = decode(placed, a)
    assert cfg(ins) == cfg(decode(rebuilt))
    print(hex(a), count, "equal", hashlib.sha256(placed).hexdigest(), "instructions", len(ins),
          "CFG indices", cfg(ins), "calls", [(hex(i.address), hex(dest(i))) for i in calls(ins)])
    if a == word:
        return placed
    f = fde[a]
    pos = rel(f+17)
    exc = obj.get_section_by_name(sec.name.replace(".text.", ".gcc_except_table.")).data()
    assert lsda(exc, decode(rebuilt)) == lsda(blob[pos:pos+32], decode(body(a)))
    assert exc == blob[pos:pos+len(exc)]
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {symbol(r): r["r_offset"] for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    base = refs[sec.name] - 8
    assert refs[sec.name.replace(".text.", ".gcc_except_table.")] == base + 17
    n = u(f)+4
    frame = bytearray(eh[base:base+n])
    cie = f + 4 - u(f + 4)
    struct.pack_into("<I", frame, 4, f + 4 - cie)
    struct.pack_into("<i", frame, 8, a - (f + 8))
    struct.pack_into("<i", frame, 17, pos - (f + 17))
    assert frame == blob[f:f+n]
    print("FDE", hex(f), "CIE", hex(cie), "placed", frame.hex())

    print("CFI program equal, LSDA", hex(pos), exc.hex(), lsda(exc, decode(rebuilt)))
    registration.update(
        target_body_sha256=hashlib.sha256(body(a)).hexdigest(),
        source_body_sha256=hashlib.sha256(placed).hexdigest(),
        raw_equal_bytes=count, instruction_count=len(ins),
        fde_va=f, cie_va=cie, lsda_va=pos,
        fde_sha256=hashlib.sha256(frame).hexdigest(), lsda_hex=exc.hex(),
    )
    return placed


helper = compare(word, "wire4word", 422)
wrapper = compare(header, "wire6header", 372)
reserve_sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
                "do_reserve_and_handle" in s.name]
print("outside window: reserve object/target lengths", reserve_sec.data_size, len(body(reserve)))

# Flip one bit in authenticated input at a time, without modifying the file.
for va, check in [
    (0x4e45574, incoming),
    (0x582363e, lambda: check_body(header, wrapper)),
    (header + 0xe5, lambda: check_body(header, wrapper)),
    (word + 0xcb, lambda: check_body(word, helper)),
]:
    blob[va-4096] ^= 1
    try:
        check()
    except AssertionError:
        print("rejected corruption", hex(va))
    else:
        raise RuntimeError(f"accepted corruption at {va:#x}")
    finally:
        blob[va-4096] ^= 1

# Emit registration evidence only after every comparison and corruption control passes.
if "--write" in sys.argv[2:]:
    packet = Path(__file__).resolve().parent
    (packet / "placed.bin").write_bytes(wrapper)
    document = {
        "schema_version": 1,
        "work_item": "RE-005-node115-resolve-serialization-58235d0-proof",
        "component": "serialization",
        "target": {
            "release": "115", "path": str(target), "sha256": digest,
            "size": len(blob),
        },
        "toolchain": {
            "rustc": "rustc 1.95.0 (59807616e 2026-04-14)",
            "edition": "2021",
            "flags": "-Copt-level=3 -Coverflow-checks=yes -Clto=thin",
            "allocator": "repository zero-dependency shim with tikv-jemallocator 0.6.0 call shape",
        },
        "source": {"rust": "wire.rs", "placed_body": "placed.bin"},
        "record": registration,
        "negative_controls": [
            "caller displacement", "writer call", "error copy", "helper reserve call",
        ],
        "limitations": [
            "Original Rust type and symbol remain inferred.",
            "Allocator, growth and unwind implementations are outside the window.",
            "No whole-module or component identity gate is claimed.",
        ],
    }
    (packet / "records.json").write_text(json.dumps(document, indent=2) + "\n")
