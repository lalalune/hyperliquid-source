"""RE-011 #3922. Run with Python 3 from the checkout root."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

assert __debug__
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = open('artifacts/node/115/hl-node', 'rb')
assert hashlib.file_digest(node, 'sha256').hexdigest() == SHA
elf = ELFFile(node)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, size):
    node.seek(next(elf.address_offsets(va)))
    b = node.read(size)
    assert len(b) == size
    return b


def digest(b):
    return hashlib.sha256(b).hexdigest()


def signed(b, off):
    return struct.unpack_from('<i', b, off)[0]


def boundary(start, end, fde, lsda):
    with open('work/index/node-115-fde.tsv') as f:
        row, = (r for r in csv.DictReader(f, delimiter='\t') if int(r['start_va'], 16) == start)
    assert row['section'] == '.text'
    assert [int(row[k], 16) for k in ('end_va', 'fde_va', 'lsda_va')] == [end, fde, lsda]
    # Both use the same zPLR CIE and signed PC-relative 32-bit fields.
    h = read(fde, 21)
    assert fde + 4 - signed(h, 4) == 0x103d604
    assert fde + 8 + signed(h, 8) == start and signed(h, 12) == end - start
    assert h[16] == 4 and fde + 17 + signed(h, 17) == lsda


slots = {0x64e22a8: 0x175ceb0, 0x64df4a0: 0x635de30, 0x64e21f8: 0x5ce88c0,
         0x64df4c0: 0x1680cab, 0x64e1088: 0x15516f0}
assert {v: a for v, k, a in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
        if v in slots and k == 8} == slots
for start, end, fde, lsda, edges in [
    (0x2e375a0, 0x2e3863e, 0x11b2fc0, 0x289374, {0x2e37647: 0x64e22a8, 0x2e3858d: 0x2ddeb60}),
    (0x175ceb0, 0x175d24e, 0x107ff10, 0x19d804, {0x175d1a1: 0x16eeaa0}),
    (0x16eeaa0, 0x16eee4d, 0x1075de0, 0x1959b8, {0x16eedbb: 0x16e7320, 0x16eee1f: 0x16e7320}),
]:
    boundary(start, end, fde, lsda)
    code = {i.address: i for i in md.disasm(read(start, end-start), start)}
    for site, dest in edges.items():
        i = code[site]
        assert i.mnemonic == 'call' and bytes(i.bytes[:-4]) in (b'\xe8', b'\xff\x15')
        assert site + i.size + signed(i.bytes, i.size-4) == dest
        print('xref', hex(site), hex(dest), '=>', hex(slots.get(dest, dest)))

resume = ('_Unwind_Resume', 0x63f0a50)
abort = ('panic_in_cleanup', 0x64df4c0)
arc = ('drop_slow', 0x64e21f8)
nested = ('drop_nested', 0x2dd79c0)
cases = [
    ('drop_limiter', 0x16e7320, 0x16e73c4, 0x1075654, 0x195064, 36,
     [('free_bytes', 0x64df4a0), arc, arc, arc, arc, resume, abort]),
    ('drop_router', 0x2ddeb60, 0x2ddeba1, 0x11a86c8, 0x283974, 28,
     [('unregister', 0x64e1088), nested, nested, resume, abort]),
]


def compare(src, target, rels, table):
    assert len(src) == len(target) == end-start
    assert table == read(lsda, table_size)
    mask = set()
    for r, (role, dest) in zip(rels, roles, strict=True):
        off = r['offset']
        assert role in r['symbol'] and r['addend'] == -4
        assert r['kind'] == (9 if dest in slots else 4)
        assert src[off:off+4] == bytes(4)
        assert start + off + 4 + signed(target, off) == dest
        mask.update(range(off, off+4))
    assert len(mask) == 4*len(roles)
    assert all(a == b or k in mask for k, (a, b) in enumerate(zip(src, target)))
    return sorted(mask)


def flip(data, index):
    b = bytearray(data)
    b[index] ^= 1
    return b


def reject(*args):
    try:
        compare(*args)
    except (AssertionError, ValueError):
        return
    raise RuntimeError('corruption accepted')


records, rows, blob = [], [], b''
with tempfile.TemporaryDirectory(dir='work') as tmp:
    lib = tmp + '/libhandles.rlib'
    cmd = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes', '--crate-type=lib']
    subprocess.run(cmd + [P/'handles.rs', '-o', lib], check=True)
    subprocess.run(cmd + ['--extern', 'handles='+lib, P/'cleanup.rs', '--emit=obj', '-o', tmp+'/probe.o'], check=True)
    stream = open(tmp+'/probe.o', 'rb')
    obj = ELFFile(stream)
    symbols = obj.get_section_by_name('.symtab')
    for name, start, end, fde, lsda, table_size, roles in cases:
        boundary(start, end, fde, lsda)
        sym, = symbols.get_symbol_by_name(name)
        src = obj.get_section(sym['st_shndx']).data()
        assert sym['st_value'] == 0 and sym['st_size'] == len(src)
        table = obj.get_section_by_name('.gcc_except_table.'+name).data()
        target = read(start, end-start)
        operands = {}
        for i in md.disasm(target, start):
            if i.mnemonic in ('call', 'jmp') and (i.imm_size == 4 or i.disp_size == 4):
                operands[i.address-start+i.size-4] = i.mnemonic
        rels = []
        for r in obj.get_section_by_name('.rela.text.'+name).iter_relocations():
            ref = symbols.get_symbol(r['r_info_sym'])
            label = ref.name or obj.get_section(ref['st_shndx']).name
            rels.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                             addend=r['r_addend'], symbol=label))
        assert sorted(operands) == [r['offset'] for r in rels]
        mask = compare(src, target, rels, table)
        reject(flip(src, 0), target, rels, table)
        reject(src[:-1], target, rels, table)
        reject(src, target, rels[:-1], table)
        reject(src, target, rels, flip(table, 5))
        for r in rels:
            reject(src, flip(target, r['offset']), rels, table)
        diffs = [i for i,(a,b) in enumerate(zip(src,target)) if a != b]
        print(name, hex(start), 'bytes', len(src), 'raw_equal', len(src)-len(diffs),
              'unmasked_equal', len(src)-len(mask), 'LSDA_equal', len(table),
              'rejected opcode, length, missing relocation, LSDA and', len(rels), 'redirects')
        rows.append(dict(id=f'node115-fp-i3922-{name.replace("_","-")}-{start:x}',
                         component='evm-rpc', target='node115', start=start, end=end,
                         label=f'evm-rpc {name} unwind cleanup ({start:#x})',
                         target_body_sha256=digest(target),
                         source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=len(blob),
                                     length=len(src), body_sha256=digest(src)),
                         source_kind='first-party clean-room rebuild',
                         boundary_basis='Complete node #115 FDE, caller edges, matching LSDA and rustc symbol',
                         evidence=str(P/'records.json'),
                         relocations=dict(path=str(P/'records.json'), pointer=['records',len(records),'relocations'])))
        records.append(dict(name=name, target_hex=target.hex(), raw_differences=diffs,
                            lsda_hex=table.hex(), destinations=[hex(d) for _,d in roles],
                            symbols=[r.pop('symbol') for r in rels], relocations=rels))
        blob += src

for record, window in zip(records, rows, strict=True):
    source = window["source"]
    record.update(start=window["start"], end=window["end"],
                  source_offset=source.get("offset", 0),
                  source_body_sha256=source["body_sha256"])
for file, content in [('bodies.bin', blob), ('records.json', dict(sha256=SHA, records=records)),
                      ('candidates.json', dict(schema_version=1, windows=rows))]:
    data = content if isinstance(content, bytes) else (json.dumps(content, indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[1:] == ['--record']:
        (P/file).write_bytes(data)
    else:
        assert (P/file).read_bytes() == data, file
