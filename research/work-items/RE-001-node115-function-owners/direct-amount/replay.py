"""Offline RE-001 #11362. Run from repository root with Python 3 and Capstone."""
import csv
import gzip
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
if not (__debug__ and sha(image) == digest):
    raise AssertionError()
if not __debug__:
    raise RuntimeError('run without -O')
print(digest, sys.version.split()[0], 'capstone', cs.__version__)
frames = {f['start']: f for f in eh_frame_records(image)[1]}
catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_text())
windows = {w['start']: w for w in catalogue['windows'] if w['target'] == 'node115'}
with gzip.open(Path(__file__).resolve().parents[1] / 'owners.tsv.gz', 'rt') as stream:
    owners = {int(r['start_va'], 16): r for r in csv.DictReader(stream, delimiter='\t')}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(s, size=None):
    f = frames[s]
    e = f['end']
    if not (0x1419300 <= s < e <= 0x63f0a00):
        raise AssertionError()
    data = image[s-4096:e-4096]
    if not (size is None or len(data) == size):
        raise AssertionError()
    ins = list(md.disasm(data, s))
    if not (ins[-1].address + ins[-1].size == e):
        raise AssertionError()
    print('FDE', hex(f['fde']), hex(s), hex(e), len(data), sha(data), owners[s]['class'])
    if s in windows:
        w = windows[s]
        if not (w['end'] == e and w['target_body_sha256'] == sha(data)):
            raise AssertionError()
        print(w['id'], w['label'])
    return ins


def ref(i):
    if not (i.mnemonic == 'lea' and 'rip' in i.op_str):
        raise AssertionError()
    t = i.address + i.size + i.disp
    if not (0x430400 <= t < 0xb9ea40):
        raise AssertionError()
    return t


def trace(ins):
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())


def call(ins, site, dest):
    i = next(i for i in ins if i.address == site)
    if not (i.mnemonic == 'call' and i.op_str == hex(dest)):
        raise AssertionError()
    print('edge', hex(site), i.bytes.hex(), hex(dest))


import io
from elftools.elf.elffile import ELFFile

objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
           Path(sys.argv[1]).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]


def function(part):
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name('.symtab').iter_symbols()
                   if part in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_size']]
    sec = obj.get_section(sym['st_shndx'])
    if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
        raise AssertionError()
    return obj, sec, sym.name


def relocations(o, sec):
    rel = o.get_section_by_name('.rela' + sec.name)
    table = o.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        yield r['r_offset'], r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym'])


elf = ELFFile(io.BytesIO(image))


def verify(field, size, write, offsets, lsda, parent, sites):
    o, sec, name = function('7dynamic17')
    raw = sec.data()
    print('source', name, len(raw), sha(raw), raw.hex())
    if not (len(raw) == size):
        raise AssertionError()
    ins = body(field, size)
    trace(ins)
    linked = bytearray(raw)
    got = {0x64e5bd8: 0x44a61d0, 0x64df4a0: 0x635de30}
    dyn = elf.get_section_by_name('.rela.dyn')
    if not ([(r['r_offset'], r['r_info_type'], r['r_addend']) for r in dyn.iter_relocations()
            if r['r_offset'] in got] == sorted((k, 8, v) for k, v in got.items())):
        raise AssertionError()
    for va in [write, *got.values()]:
        w = windows[va]
        if not (w['target_body_sha256'] == sha(image[va-4096:w['end']-4096])):
            raise AssertionError()
        print(hex(va), w['id'], w['label'], w['target_body_sha256'])
    plt = next(md.disasm(image[0x63efa50:0x63efa60], 0x63f0a50))
    trace([plt])
    if not (plt.mnemonic == 'jmp' and plt.address + plt.size + plt.disp == 0x64ee178):
        raise AssertionError()
    rel = elf.get_section_by_name('.rela.plt')
    r, = [r for r in rel.iter_relocations() if r['r_offset'] == 0x64ee178]
    if not (r['r_info_type'] == 7 and elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
    text = (4, '9write_str', write)
    drop = (9, '_rjem_sdallocx', 0x64df4a0)
    plan = [text, (9, '13format_amount', 0x64e5bd8), text, drop, drop, (4, '_Unwind_Resume', 0x63f0a50)]
    for (off, kind, add, sym), expected, (typ, token, va) in zip(relocations(o, sec), offsets, plan, strict=True):
        if not ((off, kind, add, raw[off:off+4]) == (expected, typ, -4, bytes(4))):
            raise AssertionError()
        label = sym.name or o.get_section(sym['st_shndx']).name
        if not (token in label):
            raise AssertionError()
        print(off, typ, label, hex(va), 'destination', hex(got.get(va, va)))
        struct.pack_into('<i', linked, off, va-field-off+add)
    target = image[field-4096:field-4096+size]
    if not (linked == target):
        raise AssertionError()
    fixed = set(range(size)).difference(*(range(i, i+4) for i in offsets))
    hits = [s for s, f in frames.items() if f['end']-s == size and
            all(raw[i] == image[s-4096+i] for i in fixed)]
    print('fixed-byte candidates', list(map(hex, hits)))
    if not (hits == [field]):
        raise AssertionError()
    loc = frames[field]['lsda']
    table = o.get_section_by_name('.gcc_except_table.' + name).data()
    if not (table == bytes.fromhex(lsda) == image[loc:loc+len(table)]):
        raise AssertionError()
    print('LSDA', hex(loc), table.hex())
    for i in range(len(linked) + len(table)):
        bad = linked + table
        bad[i] ^= 1
        if not (bad != target + image[loc:loc+len(table)]):
            raise AssertionError()
    print('raw', sum(a == b for a,b in zip(raw, target)), 'placed', size, 'rejected', size+len(table))
    refs = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", image)
            if 0x1418300 <= m.start() < 0x63efa00 and
            m.start()+4101+struct.unpack_from("<i", image, m.start()+1)[0] == field]
    if not (refs == sites):
        raise AssertionError()
    caller = body(parent)
    for site, key, offset in zip(sites, [b'triggerPx', b'origSz'], [128, 136], strict=True):
        call(caller, site, field)
        args = [i for i in caller if i.address < site][-5:]
        trace(args)
        if not (args[0].mnemonic == 'movsd' and args[0].op_str == f'xmm0, qword ptr [r14 + {offset:#x}]'):
            raise AssertionError()
        addr = ref(args[1])
        if not (args[3].op_str == f'ecx, {len(key)}' and image[addr:addr+len(key)] == key):
            raise AssertionError()
        print(hex(addr), key, offset)


if __name__ == '__main__':
    verify(0x260e470, 153, 0x25e8bf0, [36, 52, 73, 107, 141, 149],
           'ffff010c00420000420b79004d4c0000', 0x25ddf30, [0x25de215, 0x25de2db])
