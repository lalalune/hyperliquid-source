"""Offline RE-001 #11362. Run from repository root with Python 3 and Capstone."""
import csv
import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Path('artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert __debug__ and sha(image) == digest
if not __debug__:
    raise RuntimeError('run without -O')
print(digest, sys.version.split()[0], 'capstone', cs.__version__, flush=True)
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
    assert 0x1419300 <= s < e <= 0x63f0a00
    data = image[s-4096:e-4096]
    assert size is None or len(data) == size
    ins = list(md.disasm(data, s))
    assert ins[-1].address + ins[-1].size == e
    print('FDE', hex(f['fde']), hex(s), hex(e), len(data), sha(data), owners[s]['class'], flush=True)
    if s in windows:
        w = windows[s]
        assert w['end'] == e and w['target_body_sha256'] == sha(data)
        print(w['id'], w['label'], flush=True)
    return ins


def ref(i):
    assert i.mnemonic == 'lea' and 'rip' in i.op_str
    t = i.address + i.size + i.disp
    assert 0x430400 <= t < 0xb9ea40
    return t


def trace(ins):
    for i in ins:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)


def call(ins, site, dest):
    i = next(i for i in ins if i.address == site)
    assert i.mnemonic == 'call' and i.op_str == hex(dest)
    print('edge', hex(site), i.bytes.hex(), hex(dest), flush=True)


import io
from elftools.elf.elffile import ELFFile

field, enum = 0x260f420, 0x25da920
write = 0x25e8750
objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
           Path(sys.argv[1]).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]


def function(part):
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name('.symtab').iter_symbols()
                   if part in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_size']]
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
    return obj, sec, sym.name


def relocations(o, sec):
    rel = o.get_section_by_name('.rela' + sec.name)
    table = o.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        yield r['r_offset'], r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym'])


obj, variant, name = function('Tif$GT$9serialize')
adapter, dynamic, _ = function('7dynamic17')
table = obj.get_section_by_name('.rodata.' + name)
base = 0x5f0038
assert table.data() == bytes(20)
entries = bytearray(20)
for n, (off, kind, add, sym) in enumerate(relocations(obj, table)):
    assert (off, kind, obj.get_section(sym['st_shndx']).name) == (4*n, 2, variant.name)
    dest = enum + sym['st_value'] + add - off
    struct.pack_into('<i', entries, off, dest-base)
    print('table', n, add, hex(dest), flush=True)
assert n == 4 and entries == image[base:base+20]
print(hex(base), entries.hex(), flush=True)


def compare(o, sec, start, size, plan):
    trace(body(start, size))
    raw = sec.data()
    target = image[start-4096:start-4096+size]
    assert len(raw) == size
    linked = bytearray(raw)
    print('object', sha(raw), raw.hex(), flush=True)
    for (off, kind, add, sym), (offset, token, va) in zip(relocations(o, sec), plan, strict=True):
        assert (off, add, raw[off:off+4]) == (offset, -4, bytes(4))
        if isinstance(token, bytes):
            assert kind == 2 and sym['st_value'] == 0
            assert o.get_section(sym['st_shndx']).data() == token == image[va:va+len(token)]
        elif va == base:
            assert kind == 2 and o.get_section(sym['st_shndx']).name == table.name
        else:
            assert kind == 4 and token in sym.name
            if va == enum:
                assert sym.name == name
            else:
                assert token in windows[va]['label']
        struct.pack_into('<i', linked, off, va-start-off-4)
        print(off, kind, token, hex(va), flush=True)
    assert linked == target
    hits = [s for s, f in frames.items() if f['end']-s == size and
            all(raw[i] == image[s-4096+i] or any(j <= i < j+4 for j,_,_ in plan)
                for i in range(size))]
    print('fixed-byte candidates', list(map(hex, hits)), flush=True)
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert bad != linked
    print('raw', sum(a == b for a,b in zip(raw, target)), 'placed', size, 'rejected', size, flush=True)


w = '9write_str'
compare(adapter, dynamic, field, 304, [
    (36, w, write), (128, 'Tif', enum), (206, '11finish_grow', 0x231dc90),
    (291, '21do_reserve_and_handle', 0x231e050)])
compare(obj, variant, enum, 165, [
    (26, 'table', base), (42, b'Alo', 0x5f145e), (51, b'LiquidationMarket', 0x5f1475),
    (64, w, write), (79, b'Gtc', 0x5f1464), (88, b'FrontendMarket', 0x5f1467),
    (101, w, write), (116, b'Ioc', 0x5f1461), (129, w, write)])
for s, site, key, arg in [(0x25db6d0, 0x25db9f9, b't', 'r8, [r15 + 0x10d]'),
                          (0x25ddab0, 0x25dde4d, b'tif', 'r8, [r14 + 0xa5]')]:
    ins = body(s)
    call(ins, site, field)
    part = [i for i in ins if site-35 <= i.address <= site+10]
    trace(part)
    assert any(i.op_str == arg for i in part)
    k, = [ref(i) for i in part if i.op_str.startswith('rdx, [rip')]
    assert any(i.op_str == f'ecx, {len(key)}' for i in part)
    assert image[k:k+len(key)] == key
    print(hex(k), key.hex(), flush=True)
