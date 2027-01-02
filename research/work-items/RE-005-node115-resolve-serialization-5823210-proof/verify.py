"""RE-005 static replay. Run through rebuild.sh at repository root."""
import csv
import hashlib
from pathlib import Path

import struct
import sys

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
batch = 0x5823210
size, write = 0x581dc30, 0x581d360
owners = {batch: 0x4e45e70}
slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
edges = {batch: [0x5822b90, size, 0x64df480, 0x64df498, 0x5822910, write,
                 0x64df4a0, 0x64df498, 0x64df4a0, 0x63f0a50]}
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


# Index as locator only. Parse pcrel/sdata4 target FDEs, including CIE backrefs.
needed = set(owners) | set(owners.values()) | set(slots.values()) | {0x58220e0}
for calls in edges.values():
    needed.update(set(calls) - slots.keys() - {0x63f0a50})
needed.update({0x59681d0, 0x5967060, 0x5966a30, 0x51ffde0, 0x5966b90, 0x59676c0,
               0x4fb65f0, 0x5b561e0, 0x5b5b360, 0x58263c0})
needed.update({0x5967f70, 0x5967290, 0x59668d0, 0x5200810, 0x5966cd0, 0x59677c0,
               0x4fb64c0, 0x5b56070, 0x58267a0, 0x5963a10, 0x1681da0})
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


def dispatch(verbose=True):
    tables = []
    for a, t in [(size, 0x935b00), (write, 0x935adc)]:
        ins = decode(body(a), a)
        by_pc = {i.address: k for k, i in enumerate(ins)}
        j = next(k for k, i in enumerate(ins) if i.mnemonic == "jmp")
        assert rip(ins[j-3]) == t and ins[j].op_str == "rax"
        assert [i.op_str for i in ins[j-2:j]] == ["rax, dword ptr [rcx + rax*4]", "rax, rcx"]
        tables.append([i.bytes for i in ins[j-9:j-3]])
        arms = [t+d for d in struct.unpack_from("<9i", blob, t)]
        for tag, addr in enumerate(arms):
            k = by_pc[addr]
            if a == size:
                assert ins[k].op_str.startswith("rsi, [rip") and u(rip(ins[k])) == tag
                assert ins[k+3].mnemonic == "call" and dest(ins[k+3]) == 0x58220e0
            else:
                store = next(i for i in ins[k:k+7] if i.op_str.startswith("byte ptr"))
                assert store.mnemonic == "mov" and store.operands[1].imm == tag
                assert store.op_str.split(",")[0] in ("byte ptr [rax + rsi]", "byte ptr [rcx + rax]")
        if verbose:
            print(hex(a), len(body(a)), hex(t), "tags 0..8", *map(hex, arms))
    assert tables[0] == tables[1]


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
            if p >= min(end, len(data)):
                raise ValueError("lsda truncated leb128")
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

for a in owners:
    consumers(a)
dispatch()
for slot, addr in slots.items():
    assert any(v == slot and typ == 8 and add == addr for v, typ, add in
               struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
assert rel(0x63f0a52-4096)+4096+4 == 0x64ee178
plt = elf.get_section_by_name(".rela.plt")
assert any(r["r_offset"] == 0x64ee178 and elf.get_section(plt["sh_link"]).get_symbol(
    r["r_info_sym"]).name == "_Unwind_Resume" for r in plt.iter_relocations())
dyn = elf.get_section_by_name(".rela.dyn")
assert any(r["r_offset"] == 0x64df508 and r["r_info_type"] == 6 and
           elf.get_section(dyn["sh_link"]).get_symbol(r["r_info_sym"]).name == "memcpy"
           for r in dyn.iter_relocations())

# The two overflow sites have separate location objects with identical contents.
relative = {v: add for v, typ, add in struct.iter_unpack("<QQq", dyn.data()) if typ == 8}
assert relative[0x64df520] == 0x1681da0
for loc in (0x64b0ef0, 0x64bcb78):
    path = relative[loc]
    assert blob[path:path+37] == b"z_forks/bincode-fork/src/enc/write.rs"
    assert struct.unpack_from("<QII", blob, loc-8192+8) == (37, 78, 9)

objects = [ELFFile(p.open("rb")) for p in Path(sys.argv[1]).glob("wire.wire*.rcgu.o")]
assert len(objects) == 2
units = {}
for a, extent, key in [(batch, 621, "wire5batch"), (size, 1824, "Body9"), (write, 2244, "Body9")]:
    unit, = [(o, s) for o in objects for s in o.iter_sections()
             if s.name.startswith(".text.") and key in s.name and s.data_size == extent]
    assert len(body(a)) == extent
    units[a] = unit

# One placement per symbol. Body9 symbols come directly from the other CGU.
names = {a: s.name.removeprefix(".text.") for a, (_, s) in units.items()}
assert units[batch][0] is not units[size][0] and units[size][0] is units[write][0]
lengths = {}
# Resolve each prefix helper from disjoint calls inside its item function.
for a in (size, write):
    obj, code = units[a]
    sites = {i.address+i.size-4-a: dest(i) for i in calls(decode(body(a), a))}
    refs = []
    for r in obj.get_section_by_name(".rela"+code.name).iter_relocations():
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        if "varint_usize" in sym.name:
            assert r["r_info_type"] == 4
            refs.append((sym.name, sites[r["r_offset"]]))
    assert len(refs) == (4 if a == size else 3) and len(set(refs)) == 1
    name, va = refs[0]
    definition, = units[batch][0].get_section_by_name(".symtab").get_symbol_by_name(name)
    assert definition["st_size"] > 0 and va in fde
    lengths[name] = va
    print("prefix", name, hex(va), "item sites", len(refs),
          "object/target lengths", definition["st_size"], len(body(va)))
assert set(lengths.values()) == {0x5822b90, 0x5822910}
bindings = {
    batch: {names[size]: size, names[write]: write, "_rjem_malloc": 0x64df480,
            "handle_error": 0x64df498, "_rjem_sdallocx": 0x64df4a0, "_Unwind_Resume": 0x63f0a50},
    size: {"measure_word": 0x58220e0, "SigRef$": 0x5967f70, "Block$": 0x5967290,
           "Qc$": 0x59668d0, "Timeout$": 0x5200810, "BlockHeader$": 0x5966cd0,
           "TcVote$": 0x59677c0, "PairMainSecond$": 0x4fb64c0, "Status$": 0x5b56070,
           "Tc$": 0x58267a0, "panic_const_add_overflow": 0x64df520},
    write: {"SigRef$": 0x59681d0, "Block$": 0x5967060, "Qc$": 0x5966a30,
            "Timeout$": 0x51ffde0, "BlockHeader$": 0x5966b90, "TcVote$": 0x59676c0,
            "PairMainSecond$": 0x4fb65f0, "Status$": 0x5b561e0, "PairTail": 0x5b5b360,
            "Tc$": 0x58263c0, "do_reserve_and_handle": 0x5963a10, "memcpy": 0x64df508},
}
tables = {size: 0x935b00, write: 0x935adc}
tags = [0x459e6c, 0x45a05c, 0x459fbc, 0x459fc4, 0x459e70,
        0x459e5c, 0x45a008, 0x459e74, 0x45a0c8]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compare(a):
    obj, sec = units[a]
    syms = obj.get_section_by_name(".symtab")

    def symbol(r):
        s = syms.get_symbol(r["r_info_sym"])
        assert s["st_value"] == 0 or s.name.startswith(".Lanon.")
        return s.name or obj.get_section(s["st_shndx"]).name

    def relocations(section):
        return list(obj.get_section_by_name(".rela"+section).iter_relocations())

    def apply(buf, base, r, va):
        off, add, typ = r["r_offset"], r["r_addend"], r["r_info_type"]
        assert buf[off:off+4] == bytes(4)
        struct.pack_into("<i", buf, off, va+add-base-off)
        print(f"{off:#x} {typ} {add} {symbol(r)} {va:#x}")

    raw = sec.data()
    placed = bytearray(raw)
    ins = decode(raw)
    callfields = {i.address+i.size-4 for i in calls(ins)}
    records = relocations(sec.name)
    print("FDE", hex(fde[a]), "VA", hex(a), len(raw), names[a])
    print("unplaced", sha(raw), raw.hex())
    print("offset kind addend symbol VA")
    used = set()
    for r in records:
        off, typ = r["r_offset"], r["r_info_type"]
        name = symbol(r)
        assert r["r_addend"] == -4
        if typ == 2:
            if name == ".rodata."+names[a]:
                va = tables[a]
            elif name.startswith(".Lanon."):
                assert a == size
                sym = syms.get_symbol(r["r_info_sym"])
                tag = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:4]
                va = tags[int.from_bytes(tag, "little")]
                assert len(tag) == 4 and blob[va:va+4] == tag
            else:
                assert a == size
                va = {".data.rel.ro.": 0x64b0ef0, "anon.": 0x64bcb78}[
                    next(k for k in (".data.rel.ro.", "anon.") if name.startswith(k))]
        else:
            key, = [k for k in bindings[a] | lengths if k in name]
            va = (bindings[a] | lengths)[key]
            if va in (size, write):
                assert name == names[va] and syms.get_symbol(r["r_info_sym"])["st_shndx"] == "SHN_UNDEF"
                definition = units[va][0].get_section_by_name(".symtab").get_symbol_by_name(name)
                assert len(definition) == 1 and definition[0]["st_size"] == len(body(va))
            assert typ == (9 if va in slots or va in (0x64df508, 0x64df520) else 4)
            assert typ != 4 or va in fde or va == 0x63f0a50
            callfields.remove(off)
            used.add(key)
        apply(placed, a, r, va)
    assert not callfields and bindings[a].keys() <= used
    assert len(records) == {batch: 10, size: 41, write: 31}[a]
    assert len({r["r_offset"]+i for r in records for i in range(4)}) == 4*len(records)
    assert placed == body(a), (hex(a), [i for i, (x,y) in enumerate(zip(placed,body(a))) if x != y][:10])
    print("placed", sha(placed), "raw differences", sum(x != y for x,y in zip(raw,placed)),
          "fields", len(records), "nonfield equal", len(raw)-4*len(records), "placed equal", len(raw))
    if a in tables:
        table = ".rodata."+names[a]
        jt = bytearray(obj.get_section_by_name(table).data())
        assert len(jt) == 36
        print("jump table", hex(tables[a]))
        for k, r in enumerate(relocations(table)):
            assert symbol(r) == sec.name and r["r_info_type"] == 2 and r["r_offset"] == k*4
            apply(jt, tables[a], r, a)
        assert k == 8 and jt == blob[tables[a]:tables[a]+36]
    f = fde[a]
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {symbol(r): r["r_offset"] for r in relocations(".eh_frame")
            if r["r_info_type"] == 2 and r["r_addend"] == 0}
    pos = refs[sec.name]-8
    n = u(f)+4
    m = struct.unpack_from("<I", eh, pos)[0]+4
    assert m in (n, n+4) and not any(eh[pos+n:pos+m])
    start = 12
    if a == batch:
        ex = ".gcc_except_table."+names[a]
        assert refs[ex] == pos+17 and eh[pos+12:pos+17] == blob[f+12:f+17]
        start = 21
        exc = obj.get_section_by_name(ex).data()
        target = decode(body(a))
        assert cfg(ins) == cfg(target) and len(cfg(ins)) == 17
        assert [dest(i) for i in calls(decode(body(a), a))] == edges[a]
        assert exc == blob[rel(f+17):rel(f+17)+len(exc)]
        assert lsda(exc, ins) == [([94], 139), ([107], 140)]
        print("instructions", len(ins), "branches", len(cfg(ins)), "LSDA", exc.hex(), lsda(exc, ins))
    assert eh[pos+start:pos+n] == blob[f+start:f+n]
    print("CFI equal, FDE target/object bytes", n, m)
    return placed


expected = {a: compare(a) for a in units}


def check_batch():
    ins = decode(body(batch), batch)
    assert [dest(i) for i in calls(ins)] == edges[batch]
    for pc, reg, counter in [(0x58232a9, "r14", "rbx"), (0x58233c9, "r13", "r15")]:
        k, = [k for k, i in enumerate(ins) if i.address == pc]
        assert ins[k-2].op_str == "rsi, "+reg
        assert ins[k+2].op_str == "rax, 8" and ins[k+3].mnemonic == "jne"
        assert ins[k+4].op_str == reg+", 0x178"
        assert ins[k+5].op_str == counter+", -0x178"
        assert ins[k+6].mnemonic == "jne" and dest(ins[k+6]) == pc-9
    assert body(batch) == expected[batch]


check_batch()
for loc, check in [(0x58232aa-4096, check_batch), (0x58233ca-4096, check_batch),
                   (0x58232bc-4096, check_batch), (0x582321d-4096, check_batch),
                   (0x935b00, lambda: dispatch(False)), (0x935adc, lambda: dispatch(False)),
                   (0x4e45f04-4096, lambda: consumers(batch))]:
    blob[loc] ^= 1
    try:
        check()
    except (AssertionError, KeyError):
        print("rejected file offset", hex(loc), "xor 1")
    else:
        raise AssertionError("accepted corruption")
    finally:
        blob[loc] ^= 1
