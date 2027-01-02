"""Static caller verification. FDE and dynamic checks adapted from whole-serialization (MIT)."""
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
print("RE-005 #3907 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
import subprocess
from elftools.elf.descriptions import describe_reloc_type

packet = Path(__file__).resolve().parent
base = 0x4eff5f0
parent = 0x4e49490
block, attach, pair = 0x4fb7760, 0x4e052f0, 0x4e04e90
slow, drop = 0x5a8d7c0, 0x5a50110
slots = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64e4f98: slow}
# Symbol mapping, independent of any displacement in the compared window.
bindings = {
    'bincode_forkmNt': (4, 0x5821150), 'bincode_forkhNt': (2, 0x5b56950),
    'decode_vec_fnh': (4, 0x5824b60), '_rjem_malloc': (9, 0x64df480),
    '9BlockWireNt': (4, block), 'Lanon.': None,
    'memcpy': (9, 0x64df508), '6option6Option': (4, attach),
    '9BlockWireE9drop_slow': (9, 0x64e4f98), 'handle_alloc_error': (9, 0x64df490),
    'panic_in_cleanup': (9, 0x64df4c0), 'drop_in_place': (4, drop),
    '_Unwind_Resume': (4, 0x63f0a50), '_rjem_sdallocx': (9, 0x64df4a0),
}
literals = {b'ClientBlockWireOrTx': 0x919611, struct.pack('<IIII', 0, 0, 0, 1): 0x451270}
owners = {base, parent, slow, drop, block, attach}
needed = owners | set(slots.values()) | {pair, 0x5824840, 0x5821250, 0x5821150,
    0x5824b60, 0x5b56950, 0x5a4fc50, 0x5a59df0}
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
    if a < 4096:
        raise ValueError("body address below image base")
    return blob[a-4096:a-4096+u(fde[a]+12)]


def rip(i):
    return i.address + i.size + i.disp


def calls(ins):
    return [i for i in ins if i.mnemonic == "call"]


def dest(i):
    return i.operands[0].imm if i.operands[0].type == cs.CS_OP_IMM else rip(i)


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

def code(a):
    return decode(body(a), a)


def targets(a):
    return [dest(i) for i in calls(code(a))]


def refs(a):
    return {rip(i) for i in code(a) if i.mnemonic == 'lea' and 'rip' in i.op_str}


assert fde[base] == 0x130928c and len(body(base)) == 854
assert parent + len(body(parent)) <= base
sites = []
for k, i in enumerate(code(parent)):
    if i.mnemonic == 'call' and dest(i) == base:
        sites.append(hex(i.address))
        assert [j.op_str for j in code(parent)[k-2:k+3] if j.address != i.address] == [
            'rdi, [rsp + 0x40]', 'rsi, [rsp + 8]', 'eax, byte ptr [rsp + 0x40]', 'al, 0x12']
assert sites == ['0x4e49570', '0x4e495f8', '0x4e49767']
print('parent', hex(parent), 'calls', *sites)
assert {pair, 0x9174b5, 0x451270} <= refs(attach)
assert 0x5824840 in targets(attach) and 0x5b56950 in refs(pair)
assert targets(pair)[0:3] == [0x5821430, 0x5824b60, 0x64df480]
assert targets(0x5824b60)[0] == 0x5821250 and 0x64df508 in targets(0x5824b60)
assert any(i.op_str == 'ecx, 0x28' for i in code(0x5824840))
assert any(i.op_str == 'edx, 0xfb' for i in code(0x5821150))
typename = blob[0x9174b5:0x917534].decode()
assert typename == ('core::option::Option<alloc::sync::Arc<alloc::vec::Vec<'
                    '(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>')
print('attachment', typename)
assert targets(block)[:2] == [0x5821020, 0x59d5ea0] and 0x4fbb010 in targets(block)
assert targets(slow)[:3] == [0x64df4a0, 0x5a4fc50, 0x5a59df0]
assert targets(drop)[:3] == targets(slow)[:3]
assert any(i.op_str == 'esi, 0x368' for i in code(slow))
print('BlockWire', hex(block), 'drop', hex(drop), 'Arc slow', hex(slow),
      'shared cleanup', *map(hex, targets(slow)[:3]))

# Decode the LSDA call-site table (ULEB128) and traverse normal and unwind paths.
lsda = rel(fde[base]+17)
assert lsda == 0x380de4 and blob[lsda:lsda+4] == bytes.fromhex('ff9b3501')
pos = lsda + 5
end = pos + blob[pos-1]


def leb():
    global pos
    value = shift = 0
    while pos < end:
        x = blob[pos]
        pos += 1
        value |= (x & 127) << shift
        if x < 128:
            return value
        shift += 7
    raise ValueError('truncated ULEB')


ins = {i.address: i for i in code(base)}
pads = {}
while pos < end:
    start, size, pad, action = (leb() for _ in range(4))
    assert base + start in ins and base + start + size in set(ins) | {base + 854}
    if pad:
        for i in calls(ins.values()):
            if start <= i.address-base < start+size:
                pads[i.address] = base + pad
assert pads[0x4eff82f] == 0x4eff8f1 and pads[0x4eff8e9] == 0x4eff90d
pending, visited = [base], set()
while pending:
    a = pending.pop()
    if a in visited:
        continue
    visited.add(a)
    i = ins[a]
    if a in pads:
        pending.append(pads[a])
    if i.group(cs.CS_GRP_JUMP):
        pending.append(i.operands[0].imm)
    if i.mnemonic not in ('jmp', 'ret', 'ud2') and not (
            i.mnemonic == 'call' and dest(i) in (0x63f0a50, 0x64df4c0)):
        pending.append(a+i.size)
assert visited == ins.keys()
print('FDE', hex(fde[base]), 'LSDA', hex(lsda), 'CFG instructions', len(visited),
      'unwind edges', *[f'{k:x}->{v:x}' for k,v in pads.items()])

print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
build = Path(subprocess.check_output(['bash', packet/'build.sh'], text=True).strip())
objects = [ELFFile(f.open('rb')) for f in (build/'out').glob('node.node*.o')]
[(obj, sec)] = [(o,s) for o in objects for s in o.iter_sections()
            if s.name.startswith('.text.') and '19ClientBlockWireOrTx' in s.name]
raw = sec.data()
assert len(raw) == 854
table = obj.get_section_by_name('.rela'+sec.name)
symbols = obj.get_section(table['sh_link'])
records = []
fields = set()
for r in table.iter_relocations():
    off, kind, add = (r[k] for k in ('r_offset','r_info_type','r_addend'))
    sym = symbols.get_symbol(r['r_info_sym'])
    name = sym.name or obj.get_section(sym['st_shndx']).name
    key, = [k for k in bindings if k in name]
    if key == 'Lanon.':
        data = obj.get_section(sym['st_shndx']).data()
        address = literals[data]
        assert blob[address:address+len(data)] == data
        expected = 2
    else:
        expected, address = bindings[key]
    assert kind == expected and add == -4 and sym['st_value'] == 0
    assert raw[off:off+4] == bytes(4) and not fields.intersection(range(off,off+4))
    fields.update(range(off,off+4))
    op, = [i for i in ins.values() if i.address+i.size == base+off+4]
    assert op.mnemonic == ('lea' if kind == 2 else 'call')
    assert (op.imm_size if kind == 4 else op.disp_size) == 4
    records.append(dict(offset=off, kind=describe_reloc_type(kind,obj), addend=add,
                        symbol=name, destination=hex(address)))
assert len(records) == 21 and len(fields) == 84
# Compare the compiler's unwinding program separately from .text.
def symbol_name(r):
    sym = symbols.get_symbol(r['r_info_sym'])
    return sym.name or obj.get_section(sym['st_shndx']).name


exc_name = sec.name.replace('.text.', '.gcc_except_table.')
exc = obj.get_section_by_name(exc_name).data()
assert exc == blob[lsda:lsda+len(exc)] and len(exc) >= end-lsda
eh = obj.get_section_by_name('.eh_frame').data()
eh_refs = {symbol_name(r): r['r_offset'] for r in
           obj.get_section_by_name('.rela.eh_frame').iter_relocations()}
start = eh_refs[sec.name] - 8
assert eh_refs[exc_name] == start + 17
f = fde[base]
for lo, hi in [(0,4), (12,17), (21,u(f)+4)]:
    assert eh[start+lo:start+hi] == blob[f+lo:f+hi]
print('CFI program equal, LSDA equal', exc.hex())

# Check the actual cleanup symbol selected by this caller, not another clone.
cleanup, = [r for r in records if 'drop_in_place' in r['symbol']]
glue = obj.get_section_by_name(cleanup['symbol'])
assert len(glue.data()) == len(body(drop)) == 94
glue_refs = list(obj.get_section_by_name('.rela'+glue.name).iter_relocations())
expected_refs = [('_rjem_sdallocx',9,0x64df4a0), ('BlockParent',4,0x5a4fc50),
                 ('CommitProof',4,0x5a59df0), ('CommitProof',4,0x5a59df0),
                 ('_Unwind_Resume',4,0x63f0a50), ('panic_in_cleanup',9,0x64df4c0)]
skip = set()
for r, (name, kind, addr) in zip(glue_refs, expected_refs, strict=True):
    off = r['r_offset']
    assert name in symbol_name(r) and r['r_info_type'] == kind and r['r_addend'] == -4
    assert drop+off+4+struct.unpack_from('<i',body(drop),off)[0] == addr
    skip.update(range(off, off+4))
assert all(k in skip or x == y for k,(x,y) in enumerate(zip(glue.data(),body(drop))))
print('disjoint drop glue fixed', 94-len(skip), 'destinations', len(glue_refs))


def compare(candidate):
    if len(candidate) != len(raw):
        return False
    for r in records:
        off = r['offset']
        if base+off+4+struct.unpack_from('<i',candidate,off)[0] != int(r['destination'],16):
            return False
    return all(x == y or k in fields for k,(x,y) in enumerate(zip(raw,candidate)))


original = body(base)
assert compare(original)
for k in range(854):
    corrupt = original.copy()
    corrupt[k] ^= 1
    assert not compare(corrupt)
assert not compare(original[:-1])
sha = lambda b: hashlib.sha256(b).hexdigest()
result = dict(target=digest, start=hex(base), fde=hex(fde[base]), size=len(raw),
              symbol=sec.name[6:], object_sha256=sha(raw), target_body_sha256=sha(original),
              unplaced_hex=raw.hex(), relocations=records)
report = json.dumps(result, indent=2)+'\n'
if sys.argv[1:] == ['--record']:
    (packet/'caller.json').write_text(report)
assert (packet/'caller.json').read_text() == report
print('unplaced', sha(raw), 'target body', sha(original))
print('raw equal', sum(x == y for x,y in zip(raw,original)), '/854; fixed 770/770; destinations 21/21')
print('rejected 854 single-byte mutations and one truncation')
