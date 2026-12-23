# SPDX-License-Identifier: MIT
import csv
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path.cwd()/'tools'))
from byte_progress import compare_data

P = Path(__file__).parent.relative_to(Path.cwd())
CODEC = Path('src/node115-tif-name-codec/src/lib.rs')
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Destination, literal cluster and visitor FDE starts, in ELF VAs.
GROUPS = [
    (0x6432898, 0x5f145e, [0x25ce8d0, 0x25ceb10, 0x25ced60, 0x25cee60]),
    (0x648a608, 0x7d0c45, [0x4446ea0, 0x44470f0, 0x4447330, 0x4447430]),
    (0x64a2b28, 0x91e4f1, [0x5171010, 0x5171260]),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path):
        with path.open('rb') as f:
            elf = ELFFile(f)
            assert elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_DYN'
            self.sections = {}
            for name in ['.rodata', '.data.rel.ro', '.text']:
                s = elf.get_section_by_name(name)
                self.sections[name] = s['sh_addr'], s.data()
            self.rela = {}
            for a, info, value in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
                assert a not in self.rela
                self.rela[a] = info, value
            if path != NODE:
                sym, = elf.get_section_by_name('.dynsym').get_symbol_by_name('TIF_NAMES')
                assert sym['st_size'] == 80 and sym['st_info']['type'] == 'STT_OBJECT'
                self.table = sym['st_value']

    def read(self, name, va, n):
        base, data = self.sections[name]
        off = va - base
        assert 0 <= off <= len(data) - n
        return data[off:off+n]

    def object(self, va):
        slots = {i: self.rela[va+i] for i in range(-7, 80) if va+i in self.rela}
        return self.read('.data.rel.ro', va, 80), slots


def unpack_table(raw, slots):
    assert set(slots) == set(range(0, 80, 16))
    for i, (word, size) in enumerate(struct.iter_unpack('<QQ', raw)):
        info, addr = slots[i*16]
        assert word == 0 and info == 8 and size > 0
        yield addr, size


def xrefs(node, va, starts):
    with open('work/index/node-115-fde.tsv') as f:
        ranges = {int(r['start_va'], 16): int(r['end_va'], 16)
                  for r in csv.DictReader(f, delimiter='\t') if int(r['start_va'], 16) in starts}
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    found = []
    for start in starts:
        end = ranges[start]
        ins = list(cs.disasm(node.read('.text', start, end-start), start))
        assert ins[-1].address + ins[-1].size == end
        j, = [j for j, op in enumerate(ins) if op.mnemonic == 'lea'
              and op.operands[1].type == X86_OP_MEM and op.operands[1].mem.base == X86_REG_RIP
              and op.address + op.size + op.disp == va]
        count, = [op for op in ins[j+1:j+3] if op.mnemonic == 'mov' and op.op_str in ('ecx, 5', 'r8d, 5')]
        found.append(f'{start:x}..{end:x} {ins[j].address:x} {ins[j].bytes.hex()} '
                     f'{count.address:x} {count.bytes.hex()}')
    return found


def reject(label, check, *args):
    try:
        check(*args)
    except AssertionError:
        return label
    raise RuntimeError('control accepted ' + label)


def compare(ours, node):
    raw, slots = ours.object(ours.table)
    entries = list(unpack_table(raw, slots))
    origin = entries[0][0]
    pool = b''
    for addr, size in entries:
        assert addr == origin + len(pool)
        pool += ours.read('.rodata', addr, size)
    base, data = node.sections['.rodata']
    hits = [base+m.start() for m in re.finditer(re.escape(pool), data)]
    assert hits == [0x5f145e, 0x642190, 0x7d0c45, 0x91e4f1]
    records = dict(target=SHA, source_va=ours.table, source_slots=slots,
                   table_hex=raw.hex(), pool_hex=pool.hex(), pool_hits=hits, copies=[])
    windows = []

    def row(addr, offset, body, section, basis, rel=None):
        target = node.read(section, addr, len(body))
        rows = records['copies'][-1]['relocations'] if rel else []
        assert compare_data(body, target, rows, node.rela, addr)['raw_equal']
        windows.append(dict(id=f'node115-ob-tif-names-{addr:x}', target='node115',
            component='orderbook', label=f'Tif {basis} (0x{addr:x})', section=section,
            address=addr, size=len(body), target_body_sha256=digest(body),
            source=dict(path=str(P/'compiled.bin'), encoding='binary', offset=offset,
                        length=len(body), body_sha256=digest(body)),
            source_kind='rustc 1.95.0 linked TIF_NAMES from node115-tif-name-codec',
            boundary_basis=basis, evidence=str(P/'records.json'), relocations=rel))

    for k, (va, anchor, starts) in enumerate(GROUPS):
        def check(body, reloc):
            assert body == raw
            for (dst, n), (src, length) in zip(unpack_table(body, reloc), entries, strict=True):
                assert n == length and node.read('.rodata', dst, n) == ours.read('.rodata', src, length)
                assert dst == anchor + (src-origin)

        body, rel = node.object(va)
        check(body, rel)
        controls = [reject(f'shift {i:+}', check, *node.object(va+i)) for i in (-16, 16, 80)]
        controls.append(reject('equal length swap', check, body, {**rel, 0: rel[16], 16: rel[0]}))
        controls.append(reject('wrong identical pool', check, body, {**rel, 0: (8, hits[1])}))
        controls.append(reject('missing slot', check, body, dict(list(rel.items())[1:])))
        controls.append(reject('wrong kind', check, body, {**rel, 0: (1, anchor)}))
        controls.append(reject('bad length', check, body[:8]+b'\x04'+body[9:], rel))
        records['copies'].append(dict(va=va, anchor=anchor, raw=body.hex(),
            xrefs=xrefs(node, va, starts), rejected=controls,
            relocations=[dict(offset=i, width=8, kind=t, addend=a) for i,(t,a) in rel.items()]))
        row(va, 0, raw, '.data.rel.ro', 'five &str entries bounded by visitor count and Rust symbol',
            dict(path=str(P/'records.json'), pointer=['copies', k, 'relocations']))
        for src, length in entries[:3]:
            off = src-origin
            row(anchor+off, 80+off, pool[off:off+length], '.rodata',
                f'complete {pool[off:off+length].decode()} slice from RELA and length')
    return {'compiled.bin': raw+pool, 'records.json': records,
            'candidates.json': dict(schema_version=1, windows=[], data_windows=windows)}


def main():
    if not __debug__: raise RuntimeError('assertions required')
    assert sys.argv[1:] in ([], ['--write'])
    assert digest(NODE.read_bytes()) == SHA
    assert digest(CODEC.read_bytes()) == '341ff4b190ea42b03ae5996052f1ebca031b2153c09ff87d628e84c36b562d33'
    with tempfile.TemporaryDirectory(dir='work') as d:
        lib, so = Path(d)/'libcodec.rlib', Path(d)/'table.so'
        rust = ['rustc', '+1.95.0', '--edition=2021', '-O']
        subprocess.run(rust+['--crate-type=rlib', '--crate-name=codec', CODEC, '-o', lib], check=True)
        subprocess.run(rust+['--crate-type=cdylib', '--extern', f'codec={lib}', P/'table.rs', '-o', so], check=True)
        files = compare(Image(so), Image(NODE))
    for name, data in files.items():
        if not isinstance(data, bytes):
            data = (json.dumps(data, indent=2)+'\n').encode()
        if '--write' in sys.argv:
            (P/name).write_bytes(data)
        assert (P/name).read_bytes() == data, name
    print('PASS 3 tables, 10 xrefs, 15 RELATIVE slots and slices, 24 rejected controls')


if __name__ == '__main__':
    main()
