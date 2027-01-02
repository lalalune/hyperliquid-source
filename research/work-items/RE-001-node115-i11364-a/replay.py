"""Static #115 CIE placement test. Outputs stay under work/."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from collections import Counter
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
out = Path('work/i11364')
out.mkdir(exist_ok=True)
node = Path('artifacts/node/115/hl-node')
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
digest = lambda b: hashlib.sha256(b).hexdigest()
if not __debug__ or digest(node.read_bytes()) != sha:
    raise ValueError('require assertions and #115')
print('RE-001 #11364', sha)
catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
rust, = [w for w in catalogue['windows'] if w['id'] == 'node115-std-5cad7b0']
if not ('rust_eh_personality' in rust['label'] and rust['raw_equal_bytes'] == 1439):
    raise AssertionError()
elf = ELFFile(node.open('rb'))
elf.stream.seek(next(elf.address_offsets(rust['start'])))
if not (digest(elf.stream.read(1439)) == rust['target_body_sha256']):
    raise AssertionError()
R, C = 'rust_eh_personality', '__gxx_personality_v0'
slots = {}
dyn = elf.get_section_by_name('.dynsym')
for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
    if r['r_info_type'] == 8 and r['r_addend'] == rust['start']:
        name = R
    elif r['r_info_type'] == 1 and dyn.get_symbol(r['r_info_sym']).name == C and not r['r_addend']:
        name = C
    else:
        continue
    if not (name not in slots):
        raise AssertionError()
    slots[name] = r['r_offset']
if not (set(slots) == {R, C}):
    raise AssertionError()


def records(data):
    i = 0
    while i < len(data):
        size, = struct.unpack_from('<I', data, i)
        if not size:
            if not (i + 4 == len(data)):
                raise AssertionError()
            return
        end = i + 4 + size
        if not (size >= 4 and end <= len(data)):
            raise AssertionError()
        yield i, data[i:end]
        i = end


eh = elf.get_section_by_name('.eh_frame')
base = eh['sh_addr']
targets = {}
counts = Counter()
for pos, record in records(eh.data()):
    back, = struct.unpack_from('<I', record, 4)
    addr = base + pos
    if not back:
        targets[addr] = record
    else:
        ref = addr + 4 - back
        if not (ref in targets):
            raise AssertionError()
        counts[ref] += 1
if not (len(targets) == 3 and sum(counts.values()) == 135313):
    raise AssertionError()
sources = {}
for lang, cmd in [
    ('rust', ['rustc', '+1.95.0', '--crate-type', 'lib', '-O', '--emit=obj', packet/'probe.rs']),
    ('cpp', ['g++', '-O2', '-c', packet/'probe.cc'])
]:
    obj = out/(lang+'.o')
    subprocess.run(cmd + ['-o', obj], check=True)
    e = ELFFile(obj.open('rb'))
    symbols = e.get_section_by_name('.symtab')
    rels = list(e.get_section_by_name('.rela.eh_frame').iter_relocations())
    for off, blob in records(e.get_section_by_name('.eh_frame').data()):
        if any(blob[4:8]):
            continue
        fields = [r for r in rels if off <= r['r_offset'] < off + len(blob)]
        name = 'plain'
        if fields:
            r, = fields
            if not ((r['r_offset']-off, r['r_info_type'], r['r_addend']) == (19, 2, 0)):
                raise AssertionError()
            sym = symbols.get_symbol(r['r_info_sym'])
            slot = e.get_section(sym['st_shndx'])
            pointer, = e.get_section_by_name('.rela'+slot.name).iter_relocations()
            if not (pointer['r_info_type'] == 1 and pointer['r_offset'] == sym['st_value'] == 0):
                raise AssertionError()
            if not (pointer['r_addend'] == 0):
                raise AssertionError()
            name = symbols.get_symbol(pointer['r_info_sym']).name
            if not (sym.name == 'DW.ref.'+name and name == (R if lang == 'rust' else C)):
                raise AssertionError()
        if not (name not in sources):
            raise AssertionError()
        sources[name] = (lang, off, blob)


def place(blob, va, slot):
    if slot is None:
        return blob
    return blob[:19] + struct.pack('<i', slot - (va + 19)) + blob[23:]


rows = ['section\tstart\tend\tfde_refs\tobject\toffset\tpersonality\tpc32_slot\tsha256']
if not (set(sources) == {'plain', R, C}):
    raise AssertionError()
for name, (lang, off, blob) in sources.items():
    slot = slots.get(name)
    va, = [v for v, b in targets.items() if place(blob, v, slot) == b]
    target = targets[va]
    print(name, hex(va), counts[va], 'source', blob.hex(), 'target', target.hex())
    if slot:
        wrong = slots[C if name == R else R]
        if not (place(blob, va, wrong) != target and place(blob, va+1, slot) != target):
            raise AssertionError()
        print('rejected swapped slot', hex(wrong), 'and PC +1')
    for i in range(len(blob)):
        if slot and 19 <= i < 23:
            continue
        bad = bytearray(blob)
        bad[i] ^= 1
        if not (place(bad, va, slot) != target):
            raise AssertionError()
    print('rejected single-bit changes at', len(blob)-(4 if slot else 0), 'nonrelocated positions')
    rows.append(f'.eh_frame\t{va:#x}\t{va+len(blob):#x}\t{counts[va]}\t{lang}.o\t{off:#x}\t{name}\t{hex(slot) if slot else "-"}\t{digest(target)}')
(out/'candidates.tsv').write_text('\n'.join(rows)+'\n')
print('PASS', sum(map(len, targets.values())), 'placed CIE bytes')
