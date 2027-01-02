"""RE-005 static replay. Run through rebuild.sh at repository root."""
import csv
import hashlib
import json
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
batch, header = 0x5823210, 0x58235d0
size, write = 0x581dc30, 0x581d360
word = 0x5821f30
owners = {batch: 0x4e45e70, header: 0x4e454e0}
slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}
edges = {batch: [0x5822b90, size, 0x64df480, 0x64df498, 0x5822910, write,
                 0x64df4a0, 0x64df498, 0x64df4a0, 0x63f0a50],
         header: [0x64df480, word, word, 0x64df4a0, 0x5963a10, 0x64df498,
                  0x64df4a0, 0x63f0a50]}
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
    if not data:
        raise ValueError("decode requires non-empty data")
    ins = list(md.disasm(bytes(data), addr))
    assert ins[-1].address + ins[-1].size == addr + len(data)
    return ins


# Index as locator only. Parse pcrel/sdata4 target FDEs, including CIE backrefs.
needed = set(owners) | set(owners.values()) | set(slots.values()) | {0x58220e0}
for calls in edges.values():
    needed.update(set(calls) - slots.keys() - {0x63f0a50})
needed.update({0x59681d0, 0x5967060, 0x5966a30, 0x51ffde0, 0x5966b90, 0x59676c0,
               0x4fb65f0, 0x5b561e0, 0x5b5b360, 0x58263c0})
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


def compare(a, obj):
    name = "encode_to_vec_ref" if a == batch else "wire6header"
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and name in s.name]
    rebuilt = sec.data()
    raw = body(a)
    left, right = decode(raw), decode(rebuilt)
    assert len(left) == len(right) and cfg(left) == cfg(right)
    assert [dest(i) for i in calls(decode(raw, a))] == edges[a]
    f = fde[a]
    exc = obj.get_section_by_name(sec.name.replace(".text.", ".gcc_except_table.")).data()
    pos = rel(f+17)
    cleanup = lsda(blob[pos:pos+32], left)
    assert cleanup == lsda(exc, right)
    print(hex(a), "target/rebuilt", len(raw), len(rebuilt), "instructions", len(left),
          "branches", len(cfg(left)), "cleanup indices", cleanup)
    syms = obj.get_section_by_name(".symtab")

    def symbol(r):
        s = syms.get_symbol(r["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    reloc = list(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
    assert len(reloc) == 10
    names = ["length", "item", "_rjem_malloc", "handle_error", "length", "item",
             "_rjem_sdallocx", "handle_error", "_rjem_sdallocx", "_Unwind_Resume"]
    if a == header:
        names = ["_rjem_malloc", ".Lanon", "word", ".Lanon", "word", "_rjem_sdallocx",
                 "do_reserve_and_handle", "handle_error", "_rjem_sdallocx", "_Unwind_Resume"]
    placements = iter(edges[a])
    placed = bytearray(rebuilt)
    for r, expected in zip(reloc, names):
        off = r["r_offset"]
        assert expected in symbol(r) and r["r_addend"] == -4
        if expected == ".Lanon":
            s = syms.get_symbol(r["r_info_sym"])
            value = obj.get_section(s["st_shndx"]).data()[s["st_value"]:][:4]
            dest_va = {bytes(4): 0x459e6c, bytes([1,0,0,0]): 0x45a05c}[value]
            assert value == blob[dest_va:dest_va+4] and r["r_info_type"] == 2
        else:
            dest_va = next(placements)
            assert r["r_info_type"] == (9 if dest_va in slots else 4)
            assert any(i.address+i.size == off+4 for i in calls(right))
        struct.pack_into("<i", placed, off, dest_va - a - off - 4)
    print("call/slot VAs", *map(hex, edges[a]))
    if a == batch:
        assert [i.mnemonic for i in left if i.op_str.endswith(", 0x178")] == ["imul","add","add"]
        assert [i.op_str for i in left if i.op_str.endswith(", 0x178")] == [
            i.op_str for i in right if i.op_str.endswith(", 0x178")]
        print("extent mismatch, no byte credit. Stack", left[6].op_str, right[6].op_str)
        return
    assert exc == blob[pos:pos+len(exc)]
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {symbol(r): r["r_offset"] for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    base = refs[sec.name] - 8
    assert refs[sec.name.replace(".text.", ".gcc_except_table.")] == base + 17
    n = u(f)+4
    assert eh[base:base+4] == blob[f:f+4]
    for lo, hi in [(12,17), (21,n)]:
        assert eh[base+lo:base+hi] == blob[f+lo:f+hi]
    diff = [k for k in range(len(raw)) if placed[k] != raw[k]]
    print("CFI program equal, LSDA equal", exc.hex(), "placed differences", *map(hex,diff))
    assert diff == list(range(0xe5, 0xf9))
    for ins in [left, decode(placed)]:
        print("error stores", " / ".join(i.mnemonic+" "+i.op_str for i in ins[54:59]))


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
objfile, = Path(sys.argv[1]).glob("wire.wire*.rcgu.o")
obj = ELFFile(objfile.open("rb"))
for a in owners:
    compare(a, obj)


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
# Mutate in-memory copies after authentication, retaining valid instruction boundaries.
for offset, mask, check in [
    (0x935adc, 1, lambda: dispatch(False)),
    (0x45a05c, 1, lambda: dispatch(False)),
    (0x4e45573-4096+1, 1, lambda: consumers(header)),
    (0x5821fcf-4096+3, 8, fast_path),
]:
    blob[offset] ^= mask
    try:
        check()
    except (KeyError, AssertionError):
        print("rejected file offset", hex(offset), "xor", hex(mask))
    else:
        raise AssertionError("accepted corruption")
    finally:
        blob[offset] ^= mask


# Bind by model symbol, including repeated uses, before comparing to target bytes.
bindings = {
    ".rodata.": (2, 0x935adc), "memcpy": (9, 0x64df508),
    "SigRef$": (4, 0x59681d0), "Block$": (4, 0x5967060),
    "varint_usize": (4, 0x5822910), "Qc$": (4, 0x5966a30),
    "Timeout$": (4, 0x51ffde0), "BlockHeader$": (4, 0x5966b90),
    "TcVote$": (4, 0x59676c0), "PairMainSecond$": (4, 0x4fb65f0),
    "Status$": (4, 0x5b561e0), "PairTail$": (4, 0x5b5b360),
    "Tc$": (4, 0x58263c0), "do_reserve_and_handle": (4, 0x5963a10),
}
dyn = elf.get_section_by_name(".rela.dyn")
assert any(r["r_offset"] == 0x64df508 and r["r_info_type"] == 6 and
           elf.get_section(dyn["sh_link"]).get_symbol(r["r_info_sym"]).name == "memcpy"
           for r in dyn.iter_relocations())


def writer():
    objs = [ELFFile(path.open("rb")) for path in Path(sys.argv[1]).glob("body.body*.rcgu.o")]
    (obj, code), = [(o, s) for o in objs for s in o.iter_sections()
                    if s.name.startswith(".text.") and "Body9" in s.name]
    table = obj.get_section_by_name(code.name.replace(".text.", ".rodata."))
    symbols = obj.get_section_by_name(".symtab")

    def name(r):
        sym = symbols.get_symbol(r["r_info_sym"])
        assert sym["st_value"] == 0
        return sym.name or obj.get_section(sym["st_shndx"]).name

    raw = code.data()
    assert len(raw) == len(body(write)) == 2244
    placed = bytearray(raw)
    used = set()
    fields = []
    for r in obj.get_section_by_name(".rela"+code.name).iter_relocations():
        key, = [k for k in bindings if k in name(r)]
        typ, va = bindings[key]
        assert typ == r["r_info_type"] and r["r_addend"] == -4
        if typ == 4:
            assert va in fde
        if typ == 2:
            assert name(r) == table.name
        used.add(key)
        off = r["r_offset"]
        fields.append(f"{off:x}/{typ}/{va:x}")
        assert placed[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, va - 4 - write - off)
    assert used == bindings.keys() and len(fields) == 31
    assert placed == body(write), "placed writer mismatch"
    print("Body9 writer offset/type/VA", *fields)
    print("writer unplaced", hashlib.sha256(raw).hexdigest(), "raw differences",
          sum(a != b for a, b in zip(raw, placed)), "placed", hashlib.sha256(placed).hexdigest())
    jt = bytearray(table.data())
    assert len(jt) == 36
    for k, r in enumerate(obj.get_section_by_name(".rela"+table.name).iter_relocations()):
        assert name(r) == code.name and r["r_info_type"] == 2 and r["r_offset"] == 4*k
        struct.pack_into("<i", jt, 4*k, write + r["r_addend"] - 0x935adc - 4*k)
    assert k == 8 and jt == blob[0x935adc:0x935b00]
    eh = obj.get_section_by_name(".eh_frame").data()
    ref, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if name(r) == code.name]
    assert ref["r_info_type"] == 2 and ref["r_addend"] == 0
    pos = ref["r_offset"]-8
    f = fde[write]
    n = u(f)+4
    assert eh[pos:pos+4] == blob[f:f+4] and eh[pos+12:pos+n] == blob[f+12:f+n]
    print("writer placed 2244/2244, table 36/36, FDE size", n, "CFI program equal")
    return raw


raw = writer()
assert raw == Path(__file__).with_name("writer.bin").read_bytes()
for off in (0xac, 0x4b2):
    loc = write-4096+off
    blob[loc] ^= 1
    try:
        writer()
    except AssertionError as exc:
        assert str(exc) == "placed writer mismatch"
        print("rejected writer corruption", hex(off))
    else:
        raise AssertionError("writer control survived")
    finally:
        blob[loc] ^= 1

# Informational. Later registrations should not invalidate target evidence.
inventory = Path(__file__).parent.parent / "RE-005-node115-serialization-mapped-inventory/inventory.tsv"
with inventory.open() as stream:
    mapped = {int(r["start_va"], 16): int(r["end_va"], 16)
              for r in csv.DictReader(stream, delimiter="\t") if r["scope"] == "serialization"}
coverage = json.loads(Path("research/catalogue/byte-coverage.json").read_text())
windows = {r["start"]: r for r in coverage["windows"] if r["target"] == "node115"}
exact = {a for a, end in mapped.items() if a in windows and windows[a]["end"] == end}
print("mapped", len(mapped), "same extent", len(exact), "raw equal",
      sum(windows[a]["raw_equal"] for a in exact), "qualified",
      sum(windows[a]["relocation_qualified"] for a in exact),
      "missing", *map(hex, sorted(mapped.keys()-exact)))
for a in sorted(needed):
    print(hex(a), windows.get(a, {}).get("component", "-"))
