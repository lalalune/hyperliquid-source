# SPDX-License-Identifier: MIT
"""Predict touch relocation fields from a disjoint margin-table FDE."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
target = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest)
elf = ELFFile(io.BytesIO(target))
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(va, n):
    s, = [s for s in segments if 0 <= va - s['p_vaddr'] <= s['p_filesz'] - n]
    i = va - s['p_vaddr'] + s['p_offset']
    return target[i:i+n]


base, peer = 0x447ebf0, 0x4477d00
index = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    fields = line.split()
    index[int(fields[0], 16)] = int(fields[1], 16), int(fields[4], 16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start):
    end, fde = index[start]
    delta, length = struct.unpack('<iI', read(fde+8, 8))
    assert fde+8+delta == start and start+length == end
    ins = {i.address: i for i in md.disasm(read(start, length), start)}
    assert sum(i.size for i in ins.values()) == length
    jumps = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins for i in jumps)
    print('FDE', hex(fde), hex(start), length, 'local branches', len(jumps))
    return ins


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def destination(i):
    if i.bytes[:1] == b'\xe8':
        return i.operands[0].imm
    assert i.bytes[:2] in (b'\xff\x15', b'\xff\x25')
    return i.address+i.size+i.operands[0].mem.disp


# Inputs to placement exclude all touch calls.
other = body(peer)
sites = [0x4478091, 0x44780e1, 0x447810f, 0x447816a, 0x44784e6,
         0x4478636, 0x4478656, 0x447865b, 0x4478661]
for site in sites:
    assert other[site].mnemonic == 'call'
    show(other[site])
dying, hashed, find, entry, drain, cleanup, resume, panic, second = [
    destination(other[x]) for x in sites]
assert dying == drain == cleanup and panic == second
dyn = {addr: add for addr, info, add in struct.iter_unpack(
    '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
assert [k for k, v in dyn.items() if v == dyn[panic] and
        elf.get_section_by_name('.got')['sh_addr'] <= k <
        elf.get_section_by_name('.got')['sh_addr']+elf.get_section_by_name('.got')['sh_size']] == [panic]
print('RELATIVE', hex(panic), hex(dyn[panic]))
stub = next(md.disasm(read(resume, 6), resume))
assert stub.bytes[:2] == b'\xff\x25'
show(stub)
rela = elf.get_section_by_name('.rela.plt')
r, = [r for r in rela.iter_relocations() if r['r_offset'] == destination(stub)]
assert r['r_info_type'] == 7
unwind = elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym']).name
assert unwind == '_Unwind_Resume'
print('JUMP_SLOT', hex(destination(stub)), unwind)
rows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
for addr, tag in [(dying, 'dying_next'), (hashed, 'address hash'), (find, '4find'),
                  (entry, 'or_default'), (dyn[panic], 'panic_in_cleanup')]:
    w, = [w for w in rows if w['start'] == addr and tag in w['label']]
    assert w['raw_equal'] and w['end'] == index[addr][0]
    assert hashlib.sha256(read(addr, w['bytes'])).hexdigest() == w['target_body_sha256']
    print(w['id'], w['bytes'], w['target_body_sha256'])
del rows
default = body(entry)
for va in [entry+16, 0x4717f1b, 0x4717f4e, 0x4717f6d, 0x4717f93]:
    show(default[va])

places = {'dying_next': dying, '4hash': hashed, '4find': find,
          'or_default': entry, unwind: resume, 'panic_in_cleanup': panic}
crate = Path('src/node115-risk-user-time-touch')
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp).resolve()
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for args in [['build'], ['test', '--test', 'touch']]:
        cmd = ['cargo', '+1.95.0', *args, '--release', '--offline', '--locked',
               '-j2', '-p', 'user_time_l1', '--target-dir', str(out)]
        result = subprocess.run(cmd, cwd=crate, stdout=subprocess.PIPE, text=True, check=True)
        if args[0] == 'test':
            assert '1 passed' in result.stdout
            print('consume_mixed_keys passed')
    lib, = sorted((out/'release/deps').glob('libuser_time_l1-*.rlib'))
    subprocess.run(['ar', 'x', lib], cwd=out, check=True)
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(out.glob('*.o'))]
    (obj, section), = [(o, s) for o in objects for s in o.iter_sections()
                    if s.name.startswith('.text.') and '6Holder5touch' in s.name]
    code = section.data()
    rel, = [s for s in obj.iter_sections() if s.name == '.rela'+section.name]
    symbols = obj.get_section(rel['sh_link'])
    print('object', section.name, code.hex())
    predictions = {}
    for r in rel.iter_relocations():
        name = symbols.get_symbol(r['r_info_sym']).name
        addr, = [v for k, v in places.items() if k in name]
        off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
        assert kind == (9 if addr == panic else 4) and add == -4
        assert code[off:off+4] == bytes(4)
        expected = struct.pack('<i', addr+add-(base+off))
        predictions[off] = expected
        print('RELA', off, kind, add, name, hex(addr), expected.hex())

touch = body(base)
actual = read(base, index[base][0]-base)
assert len(actual) == len(code) == 500
calls = [i for i in touch.values() if i.mnemonic == 'call']
assert {i.address+i.size-base-4 for i in calls} == predictions.keys()
assert len(predictions) == 8
for i in calls:
    show(i)
for i in touch.values():
    if 0x447ed64 <= i.address < 0x447ed78:
        show(i)
fields = {j for off in predictions for j in range(off, off+4)}
raw = [j for j in range(500) if code[j] != actual[j]]
print('raw differences', len(raw), raw)
assert len(raw) == 30 and len(fields) == 32


def errors(data):
    return ([j for j in range(500) if j not in fields and data[j] != code[j]],
            [i for i, value in predictions.items() if data[i:i+4] != value])


assert errors(actual) == ([], [])
print('468 literal + 32 predicted = 500 equal, no exclusions')
for j in [*predictions, 0]:
    corrupt = bytearray(actual)
    corrupt[j] ^= 1
    assert errors(corrupt) == (([], [j]) if j in fields else ([j], []))
    print('rejected bit flip', j)
