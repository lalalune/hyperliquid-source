# SPDX-License-Identifier: MIT
"""Static ELF comparison. No target execution or machine code rewriting."""
import hashlib
import io
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise SystemExit("requires assertions")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest)
elf = ELFFile(target.open("rb"))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
V = 0x294ef80
index = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, _, size, _, fde, *_ = line.split()
    index[int(a, 16)] = int(size), int(fde, 16)


def read(v, n):
    elf.stream.seek(next(elf.address_offsets(v, n)))
    return elf.stream.read(n)


def i32(data, pos):
    return struct.unpack_from("<i", data, pos)[0]


def body(v):
    size, addr = index[v]
    f = read(addr, 16)
    assert addr + 8 + i32(f, 8) == v and i32(f, 12) == size
    return read(v, size)


def decode(v):
    code = body(v)
    ins = list(md.disasm(code, v))
    assert sum(i.size for i in ins) == len(code)
    return ins


def calls(v):
    return [(i.address, i.operands[0].imm) for i in decode(v)
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM]


def relocs(e, s):
    rs = e.get_section_by_name(".rela" + s.name)
    tab = e.get_section(rs["sh_link"])
    return [(r["r_offset"], r["r_info_type"], r["r_addend"],
             tab.get_symbol(r["r_info_sym"])) for r in rs.iter_relocations()]


objects = []
for path in sorted(Path("work/610/release/deps").glob("recon-*.vault_summaries_select-*.rcgu.o")):
    data = path.read_bytes()
    if data.startswith(b"\x7fELF"):
        objects.append(ELFFile(io.BytesIO(data)))


def definition(name):
    (result,) = [(e, s) for e in objects for s in e.get_section_by_name(".symtab").iter_symbols()
                 if s.name == name and isinstance(s["st_shndx"], int)]
    e, sym = result
    return e, e.get_section(sym["st_shndx"]), sym["st_value"]


(obj, sec), = [(e, s) for e in objects for s in e.iter_sections()
               if s.name.startswith(".text.") and "6Cloned" in s.name
               and "12VaultSummary" in s.name and "4next" in s.name and s.data_size == 542]
code = sec.data()
rs = relocs(obj, sec)
assert len(rs) == 8 and all(add == -4 for _, _, add, _ in rs)
print("selector", sec.name, code.hex())
clone_sym, = [s.name for _, _, _, s in rs if "clone_subtreeAhj14_" in s.name]
co, cs, off = definition(clone_sym)
assert off == 0 and cs.data_size == 968
cr = relocs(co, cs)
mask = {p + k for p, _, _, _ in cr for k in range(4)}
compiled = cs.data()
peers = []
for v, (size, _) in index.items():
    if size == len(compiled):
        b = body(v)
        if all(i in mask or x == b[i] for i, x in enumerate(compiled)):
            assert [d for _, d in calls(v) if d == v] == [v, v]
            peers.append(v)
print("clone_subtree candidates excluding", len(mask), "field bytes", *map(hex, peers))

# Independent BTreeMap::clone wrappers, identified by size, root/length
# tests, sole direct call and unwrap Location. No selector bytes consulted.
wrappers = []
for v, (size, _) in index.items():
    if size != 69:
        continue
    prefix = [(i.mnemonic, i.op_str) for i in md.disasm(body(v), v, count=6)]
    if [m for m, _ in prefix] != ["push", "cmp", "je", "mov", "test", "je"]:
        continue
    if prefix[1][1] != "qword ptr [rsi + 0x10], 0" or prefix[3][1] != "rax, qword ptr [rsi]":
        continue
    edges = calls(v)
    if len(edges) == 1 and edges[0][1] in peers:
        wrappers.append((v, edges[0][1]))
(wrapper, clone), = wrappers
lea, = [i for i in decode(wrapper) if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP]
loc = lea.address + lea.size + lea.disp
print("unique wrapper", hex(wrapper), "calls", hex(clone), "lea", hex(loc))
assert len(peers) == 7 and (wrapper, clone) == (0x246ca40, 0x245e760)
assert clone in dict(calls(0x2754c70)).values()
assert any(i.mnemonic == "lea" and i.address + i.size + i.disp == loc for i in decode(0x2754c70))

# Resolve only through dynamic metadata and independently registered helpers.
got = elf.get_section_by_name(".got")
anchors = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
           "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed": 0x1680c10,
           "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": 0x141e264}
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes(), object_pairs_hook=_strict_object_pairs_267_0104)
for addr in [*anchors.values(), wrapper, clone]:
    row, = [w for w in catalogue["windows"] if w["start"] == addr and w["target"] == "node115"]
    assert row["raw_equal_bytes"] == len(body(addr))
    assert row["target_body_sha256"] == hashlib.sha256(body(addr)).hexdigest()
    print("registered helper", hex(addr), row["id"])
del catalogue
slots = {}
dynamic = elf.get_section_by_name(".dynsym")
for name in (".rela.dyn", ".rela.plt"):
    for pos, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(name).data()):
        kind = info & 0xffffffff
        if pos == loc and kind == 8:
            filename = add
        if kind == 8 and add in anchors.values() and got["sh_addr"] <= pos < got["sh_addr"] + got.data_size:
            assert add not in slots
            slots[add] = pos
        if kind in (6, 7):
            sym = dynamic.get_symbol(info >> 32).name
            if (kind, sym) in [(6, "memcpy"), (7, "_Unwind_Resume")]:
                assert sym not in slots
                slots[sym] = pos
dest = {k: slots[v] for k, v in anchors.items()}
for k, v in anchors.items():
    print(k, "GOT", hex(dest[k]), "RELATIVE", hex(v), "FDE", len(body(v)))
dest["memcpy"] = slots["memcpy"]
plt = elf.get_section_by_name(".plt")
stub, = [i.address for i in md.disasm(plt.data(), plt["sh_addr"])
         if i.mnemonic == "jmp" and i.operands[0].mem.base == X86_REG_RIP
         and i.address + i.size + i.disp == slots["_Unwind_Resume"]]
dest["_Unwind_Resume"] = stub
dest[clone_sym] = clone
anon, = [s.name for _, kind, _, s in rs if kind == 2]
oe, os, offset = definition(anon)
(roff, rtype, add, sym), = relocs(oe, os)
assert (roff, rtype, add, offset) == (0, 1, 0, 0)
n, line, col = struct.unpack_from("<QII", os.data(), 8)
path = oe.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:n]
tn, tl, tc = struct.unpack("<QII", read(loc + 8, 16))
suffix = b"/library/alloc/src/collections/btree/map.rs"
assert path.endswith(suffix) and read(filename, tn).endswith(suffix)
assert (line, col) == (tl, tc) == (306, 46)
print("Location map.rs", line, col, "target path length", tn)
dest[anon] = loc

caller = 0x235d840
sites = [s for s, d in calls(caller) if d == V]
assert len(sites) == 2
print("collector FDE", len(body(caller)), "calls selector at", *map(hex, sites))
ins = decode(V)
starts = {i.address for i in ins}
for i in ins:
    if i.group(CS_GRP_JUMP):
        assert i.operands[0].imm in starts
    if i.mnemonic in ("call", "jae", "jne", "cmp", "test", "je") or i.address == V + 0x1e3:
        print(hex(i.address), i.mnemonic, i.op_str)
actual = body(V)
fields = {p + k for p, _, _, _ in rs for k in range(4)}
assert len(actual) == len(code) and len(fields) == 32
assert {i for i, x in enumerate(code) if actual[i] != x} == fields


def compare(bindings, log=False):
    # Compare signed ELF displacements separately. Never modify either body.
    for p, kind, add, sym in rs:
        assert kind == (2 if sym.name == anon else 4 if sym.name in (clone_sym, "_Unwind_Resume") else 9)
        addr = bindings[sym.name]
        expect = struct.pack("<i", addr + add - (V + p))
        if log:
            print(p, {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], add, sym.name, hex(addr), expect.hex())
        if actual[p:p+4] != expect:
            return False
    return True


assert compare(dest, True)
assert not compare({**dest, clone_sym: next(x for x in peers if x != clone)})
print("510 raw + 32 predicted = 542/542; alternate recursive peer rejected")

# Decode actual PC-relative FDE and its two object relocations.
eh = obj.get_section_by_name(".eh_frame")
fr = relocs(obj, eh)
pc, = [p for p, k, a, s in fr if k == 2 and a == 0 and s["st_shndx"] == obj.get_section_index(sec.name)]
ls, = [obj.get_section(s["st_shndx"]) for p, k, a, s in fr if p == pc + 9 and k == 2 and a == 0]
assert ls.name == ".gcc_except_table." + sec.name[6:]
of = eh.data()[pc-8:pc-4+i32(eh.data(), pc-8)]
fa = index[V][1]
tf = read(fa, 4 + i32(read(fa, 4), 0))
cie = fa + 4 - i32(tf, 4)
assert read(cie + 8, 6) == b"\x01zPLR\0" and read(cie + 23, 2) == b"\x1b\x1b"
assert tf[12:17] == of[12:17] and tf[16] == 4
assert tf[21:].rstrip(b"\0") == of[21:].rstrip(b"\0")
print("FDE", hex(fa), "build/node lengths", len(of), len(tf), "object PC32 offsets", pc, pc+9)
print("object FDE", of.hex(), "node", tf.hex())
lp = fa + 17 + i32(tf, 17)
table = ls.data()
assert table[:3] == b"\xff\xff\x01" and table[3] == 17
assert len(table) == 24 and table == read(lp, len(table))
print("LSDA", hex(lp), table.hex())


def rows(raw):
    buf = io.BytesIO(raw[4:4+raw[3]])

    def uleb():
        value = shift = 0
        while True:
            byte = buf.read(1)[0]
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7
    while buf.tell() < raw[3]:
        yield (uleb(), uleb(), uleb(), uleb())


protected, = [r for r in rows(table) if r[2]]
start, length, pad, action = protected
assert V + pad in starts and action == 0
covered = [i.address for i in ins if i.mnemonic == "call" and start <= i.address - V < start + length]
assert covered == [0x294f0b2, 0x294f16a]
assert [i.address for i in ins if i.address >= V + pad and i.mnemonic == "call"] == [0x294f190, 0x294f199]
print("cleanup", hex(V+start), hex(V+start+length), "->", hex(V+pad), "calls", *map(hex, covered))
bad = bytearray(table)
bad[13] ^= 1
badrow, = [r for r in rows(bad) if r[2]]
assert badrow[:2] == protected[:2] and V + badrow[2] not in starts
print("corrupt LSDA landing", hex(V+badrow[2]), "rejected: not an instruction boundary")
