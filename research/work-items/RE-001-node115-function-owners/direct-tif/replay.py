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

field, enum = 0x260eef0, 0x25da5c0
write = 0x25e8bf0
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


obj, variant, name = function('Tif$GT$9serialize')
adapter, dynamic, _ = function('7dynamic17')
table = obj.get_section_by_name('.rodata.' + name)


def compare(o, sec, start, size, plan, table_va=None):
    ins = body(start, size)
    if start in (field, enum):
        trace(ins)
    raw = sec.data()
    target = image[start-4096:start-4096+size]
    if not (len(raw) == size):
        raise AssertionError()
    linked = bytearray(raw)
    print('object', sha(raw), raw.hex() if start in (field, enum) else 'same enum')
    for (off, kind, add, sym), (offset, token, va) in zip(relocations(o, sec), plan, strict=True):
        if not ((off, add, raw[off:off+4]) == (offset, -4, bytes(4))):
            raise AssertionError()
        if isinstance(token, bytes):
            if not (kind == 2 and sym['st_value'] == 0):
                raise AssertionError()
            if not (o.get_section(sym['st_shndx']).data() == token == image[va:va+len(token)]):
                raise AssertionError()
        elif va == table_va:
            if not (kind == 2 and o.get_section(sym['st_shndx']).name == table.name):
                raise AssertionError()
        else:
            if not (kind == 4 and token in o.get_section(sym["st_shndx"]).name):
                raise AssertionError()
            if va == enum:
                if not (o.get_section(sym["st_shndx"]).name == variant.name):
                    raise AssertionError()
            else:
                if not (token in windows[va]['label']):
                    raise AssertionError()
        struct.pack_into('<i', linked, off, va-start-off-4)
        print(off, kind, token, hex(va))
    if not (linked == target):
        raise AssertionError()
    hits = [s for s, f in frames.items() if f['end']-s == size and
            all(raw[i] == image[s-4096+i] or any(j <= i < j+4 for j,_,_ in plan)
                for i in range(size))]
    if not (hits == ([field] if start == field else [enum, 0x4497590, 0x5192420])):
        raise AssertionError()
    print('fixed-byte candidates', list(map(hex, hits)))
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (bad != linked):
            raise AssertionError()
    print('raw', sum(a == b for a,b in zip(raw, target)), 'placed', size, 'rejected', size)


reserve = ('21do_reserve_and_handle', 0x231e050)
compare(adapter, dynamic, field, 138, [
    (30, '9write_str', write), (98, 'Tif', enum), (125, *reserve)])
calls = [404, 452, 501, 549, 598, 646, 695, 743, 792, 840]
for start, base, literal, helper in [
        (enum, 0x5f0024, 0x5f1475, 0x231e050),
        (0x4497590, 0x7cf604, 0x7d0c5c, 0x43bd910),
        (0x5192420, 0x91d250, 0x91e508, 0x5963a10)]:
    if not (windows[helper]['target_body_sha256'] == sha(image[helper-4096:frames[helper]['end']-4096])):
        raise AssertionError()
    if not (table.data() == bytes(20)):
        raise AssertionError()
    entries = bytearray(20)
    for n, (off, kind, add, sym) in enumerate(relocations(obj, table)):
        if not ((off, kind, obj.get_section(sym['st_shndx']).name) == (4*n, 2, variant.name)):
            raise AssertionError()
        dest = start + sym['st_value'] + add - off
        struct.pack_into('<i', entries, off, dest-base)
        print('table', n, add, hex(dest))
    if not (n == 4 and entries == image[base:base+20]):
        raise AssertionError()
    print(hex(base), entries.hex())
    compare(obj, variant, start, 863, [
        (13, 'table', base), (133, b'LiquidationMarket', literal),
        *((off, reserve[0], helper) for off in calls)], base)
    for off in range(20):
        corrupt = entries.copy()
        corrupt[off] ^= 1
        if not (corrupt != image[base:base+20]):
            raise AssertionError()
    print('rejected table mutations', len(entries))

sites = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", image)
         if 0x1418300 <= m.start() < 0x63efa00 and
         m.start()+4101+struct.unpack_from("<i", image, m.start()+1)[0] == field]
if not (sites == [0x25de2ff]):
    raise AssertionError()
parent = body(0x25ddf30, 1401)
call(parent, 0x25de2ff, field)
args = [i for i in parent if 0x25de2e6 <= i.address < 0x25de2ff]
trace(args)
key = ref(args[1])
if not (image[key:key+3] == b'tif' and args[3].op_str == 'ecx, 3'):
    raise AssertionError()
if not (args[0].op_str == 'r8, [r14 + 0xa5]'):
    raise AssertionError()
print('key', hex(key), image[key:key+3], 'offset', 165)
