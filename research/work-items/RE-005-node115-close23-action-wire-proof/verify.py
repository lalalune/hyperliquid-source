"""Static RE-005 replay. Run with assertions enabled from the repository root."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from io import BytesIO
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
here = Path(__file__).parent
items = here.parent
sha = lambda b: hashlib.sha256(b).hexdigest()
image = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', sha(image), 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(BytesIO(image))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size, name='.text'):
    s = elf.get_section_by_name(name)
    delta = va - s['sh_addr']
    assert 0 <= delta <= s['sh_size'] - size
    p = s['sh_offset'] + delta
    return image[p:p+size]


with open('work/index/node-115-fde.tsv') as f:
    index = {int(r['start_va'], 16): (int(r['size']), int(r['fde_va'], 16))
             for r in csv.DictReader(f, delimiter='\t') if r['section'] == '.text'}


def body(va):
    n, p = index[va]
    # #115 zR and zPLR CIEs use PC-relative signed 32-bit initial locations.
    _, back, rel, size = struct.unpack('<IIiI', read(p, 16, '.eh_frame'))
    assert p+4-back in (0xca6ed8, 0x103d604)
    assert (p+8+rel, size) == (va, n)
    return read(va, n)


def decode(b, va):
    ins = list(md.disasm(b, va))
    assert sum(i.size for i in ins) == len(b)
    return ins


def unique(label, source, offsets, extra=0, after=None, near=None):
    # Never use recorded target starts, resolved fields or target hashes as selectors.
    mask = {i for o in offsets for i in range(o, o+4)}
    candidates = [a for a, (n, _) in index.items() if n == len(source)+extra]
    hits = []
    for a in candidates:
        b = read(a+extra, len(source))
        if all(i in mask or x == y for i, (x, y) in enumerate(zip(b, source))):
            hits.append(a)
    print(label, 'same-size', len(candidates), 'nonrel', len(source)-len(mask),
          'hits', [hex(a) for a in hits[:5]])
    if after is not None:
        hits = [a for a in hits if a == (after+len(body(after))+15) & ~15]
    if near is not None:
        hits = [min(hits, key=lambda a: abs(a-near))]
    only, = hits
    body(only)
    return only


def build(path, log=True):
    rust = ['rustc', '+1.95.0']
    if log:
        print(subprocess.check_output(rust+['-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(rust+['--target', 'x86_64-unknown-linux-gnu', '--crate-type=lib',
                             '-O', '-Ccodegen-units=2', '-Clto=off', '--emit=obj',
                             '--out-dir', tmp, path], check=True)
        objects = [ELFFile(BytesIO(f.read_bytes())) for f in Path(tmp).glob('*.o')]
    functions = {}
    for obj in objects:
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC':
                data = obj.get_section(sym['st_shndx']).data()
                assert sym['st_size'] == len(data) and not sym['st_value']
                functions[sym.name] = data
        rel = obj.get_section_by_name('.rela.text.probe')
        if rel:
            fields = []
            for r in rel.iter_relocations():
                sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                kind = r['r_info_type']
                assert r['r_addend'] == -4 and not sym['st_value']
                value = obj.get_section(sym['st_shndx']).data() if kind == 2 else sym.name
                fields.append((r['r_offset'], kind, value))
    assert [k for _, k, _ in fields] == [2]*4+[4]
    assert [v for _, _, v in fields[:4]] == [b'Action', b'SpotDeploy', b'type', b'spotDeploy']
    if log:
        for name in sorted(functions):
            print(name, functions[name].hex())
    return functions['probe'], functions[fields[-1][2]], fields


rust_path = here/'probe.rs'
probe, child, fields = build(rust_path)
assert len(probe) == 142
# Split at the first stack allocation, leaving both early exits in the prefix.
cut, = [i.address for i in decode(probe, 0) if i.mnemonic == 'sub' and i.op_str.startswith('rsp')]
candidate = unique('probe tail', probe[cut:], [o-cut for o, _, _ in fields], cut+1)
dispatch = items/'RE-005-node115-action-serialize-dispatch'
rec = json.loads((dispatch/'records.json').read_text())['records'][0]
start = rec['source_offset']
src = (dispatch/'rebuilt.bin').read_bytes()[start:start+rec['length']]
assert sha(src) == rec['source_body_sha256']
ordinary = unique('Action serializer', src, [r['offset'] for r in rec['relocations']], after=candidate)
wave = items/'RE-005-node115-wave20-rmp-serde-a-census'
doc = json.loads((wave/'windows.json').read_text())
record = doc['records'][374]
window, = [w for w in doc['windows'] if w['relocations']['pointer'][1] == 374]
assert 'write_array_len' in window['label']
s = window['source']
array = (wave/'bodies.bin').read_bytes()[s['offset']:s['offset']+713]
assert sha(array) == s['body_sha256']
length = unique('array length', array, [r['offset'] for r in record['relocations']], near=0x41d4870)

# Recover the other serializer's arm independently through its jump table.
code = decode(body(ordinary), ordinary)
lea, = [i for i in code[:10] if i.mnemonic == 'lea' and 'rip' in i.op_str]
table = lea.address + lea.size + lea.disp
assert [i.mnemonic for i in code[code.index(lea)+1:code.index(lea)+4]] == ['movsxd','add','jmp']
entries = struct.unpack('<92i', read(table, 368, '.rodata'))
arm = table + entries[27]
arm_code = [i for i in code if arm <= i.address < table+min(x for x in entries if x > entries[27])]
call, = [i for i in arm_code if i.mnemonic == 'call']
spot = call.operands[0].imm
addresses = [i.address+i.size+i.disp for i in arm_code if i.mnemonic == 'lea' and 'rip' in i.op_str]
assert len(addresses) == 4
for addr, (_, _, name) in zip(addresses, fields):
    assert read(addr, len(name), '.rodata') == name
reject = (spot + len(body(spot)) + 15) & ~15
assert body(reject) == child
print(f'table={table:#x} [27]={arm:#x} spot={spot:#x} aligned helper={reject:#x} raw={child.hex()}')

# Compare signed PC-relative predictions. No code or object bytes are modified.
def check_field(data, base, off, dest, addend):
    predicted = struct.pack('<i', dest+addend-(base+off))
    actual = data[off:off+4]
    def matches(buf):
        return buf[off:off+4] == predicted

    assert matches(data)
    print(f'{base:#x}+{off:#x} -> {dest:#x} predicted={predicted.hex()} actual={actual.hex()}')
    for j in range(4):
        bad = bytearray(data)
        bad[off+j] ^= 1
        assert not matches(bad)


b = body(candidate)
prefix = decode(b[:cut+1], candidate)
assert [i.mnemonic for i in prefix] == [
    'mov','sub','mov','cmovae','mov','lea','cmp','jae','ret','cmp','jae','ret']
assert [prefix[j].operands[0].imm for j in [7,10]] == [prefix[9].address, candidate+cut+1]
assert prefix[4].op_str == 'al, 1'
compiled = decode(probe[:cut], 0)
assert [(i.mnemonic, i.op_str) for i in compiled[:4]] == [
    (i.mnemonic, i.op_str) for i in prefix[:4]]
assert [i.bytes for i in compiled[4:10]] == [prefix[j].bytes for j in (5,4,6,7,8,9)]
assert compiled[10].mnemonic == 'jb' and compiled[10].operands[0].imm == compiled[8].address
print('prefix compiled', probe[:cut].hex(), 'target', b[:cut+1].hex())
print('tail raw', sum(x == y for x,y in zip(probe[cut:], b[cut+1:])), '/', len(b)-cut-1)
for (off, kind, name), dest in zip(fields, addresses+[reject]):
    print('object', hex(off), 'PC32' if kind == 2 else 'PLT32', name, '-4')
    check_field(b, candidate, off+1, dest, -4)

writer = items/'RE-010-node115-action-inner-writer'
r = json.loads((writer/'records.json').read_text())['records'][0]
base = 0x41d4870
target = body(base)
source = bytes.fromhex((writer/'rebuilt.hex').read_text())[:len(target)]
assert sha(source) == r['source_body_sha256']
rels = {v['offset']:v for v in r['relocations']}
mask = {o+j for o in rels for j in range(4)}
diff = {j for j,(x,y) in enumerate(zip(source,target)) if x != y}
assert len(target) == len(source) == 702 and diff <= mask and len(diff) == 51
ins = {i.address-base:i for i in decode(target,base)}
assert ins[317].op_str == 'al, 1' and ins[319].mnemonic == 'je'
resolved = set()
for off,dest in [(76,length),(211,ordinary),(313,candidate),(343,length)]:
    v = rels[off]
    assert (v['kind'], v['addend']) == (4,-4)
    assert ('write_array_len' if dest == length else 'Action') in v['symbol']
    assert ins[off-1].mnemonic == 'call' and ins[off-1].size == 5
    check_field(target, base, off, dest, v['addend'])
    resolved.update(range(off,off+4))
print('writer raw differences', len(diff), 'explained',len(diff & resolved),
      'remaining',len(diff-resolved),'open fields',len(rels)-4)
print('PASS 36 single-byte corruptions rejected across 9 predictions')

for offset, twin in [(76, 0x25e7940), (343, 0x25e7940), (211, 0x36b3f80)]:
    assert target[offset:offset+4] != struct.pack('<i', twin-base-offset-4)
print('rejected 3 alternate caller bindings')

# Change a real domain boundary and compile again. The wrong upper limit
# leaves the common tail intact, demonstrating why its match alone is insufficient.
with tempfile.TemporaryDirectory(dir='work') as tmp:
    bad_path = Path(tmp)/'probe.rs'
    bad_path.write_text(rust_path.read_text().replace('28..92', '28..91'))
    wrong, _, _ = build(bad_path, log=False)
    assert wrong[cut:] == probe[cut:]
    assert decode(wrong, 0)[6].bytes != prefix[6].bytes
    print('rejected Rust upper bound 91, unchanged tail, wrong compare',
          decode(wrong, 0)[6].bytes.hex(), 'vs', prefix[6].bytes.hex())
