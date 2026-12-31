#!/usr/bin/env python3
"""RE-007 #3916: rebuild and bind seven lower-half diagnostic formatter FDEs.

The target is read as data only. No target operand is written into source code.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LITERAL = b'struct UserState'
LITERAL_VA = 0x456830
SYMBOL = '<risk_expectation_bindings::UserStateExpectation as core::fmt::Display>::fmt'
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target',
                   CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        print('clean build:', *BUILD, flush=True)
        subprocess.run(BUILD, cwd=HERE, env=env, check=True)
        found = []
        for path in sorted(Path(tmp, 'target/release/deps').glob('*.rcgu.o')):
            raw = path.read_bytes()
            if not raw.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(raw))
            symbols = elf.get_section_by_name('.symtab')
            for sym in symbols.iter_symbols():
                if '20UserStateExpectation' not in sym.name or not sym['st_size']:
                    continue
                name = subprocess.check_output(['c++filt', '-i', sym.name], text=True).strip()
                if name != SYMBOL:
                    continue
                idx, pos, size = sym['st_shndx'], sym['st_value'], sym['st_size']
                section = elf.get_section(idx)
                require(pos == 0 and size == len(section.data()), 'whole compiler function')
                edges = []
                for sec in elf.iter_sections():
                    if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != idx:
                        continue
                    table = elf.get_section(sec['sh_link'])
                    for reloc in sec.iter_relocations():
                        dest = table.get_symbol(reloc['r_info_sym'])
                        require(isinstance(dest['st_shndx'], int), 'defined literal symbol')
                        contents = elf.get_section(dest['st_shndx']).data()
                        literal = contents[dest['st_value']:dest['st_value'] + dest['st_size']]
                        edges.append(dict(offset=reloc['r_offset'], width=4,
                                          kind=reloc['r_info_type'], addend=reloc['r_addend'],
                                          literal_hex=literal.hex()))
                found.append((section.data(), edges))
        require(len(found) == 1, 'unique post-ThinLTO formatter')
        return found[0]


class Target:
    def __init__(self):
        self.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        require(sha(self.data) == SHA, 'target digest')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.fdes = {f['start']: f['end'] for f in eh_frame_records(self.data)[1]}
        self.rela = {a: (i, d) for a, i, d in struct.iter_unpack(
            '<QQq', self.elf.get_section_by_name('.rela.dyn').data())}

    def read(self, va, length, section=None):
        for sec in self.elf.iter_sections():
            if sec['sh_type'] == 'SHT_NOBITS' or section and sec.name != section:
                continue
            begin = va - sec['sh_addr']
            if sec['sh_addr'] and 0 <= begin <= sec['sh_size'] - length:
                off = sec['sh_offset'] + begin
                return self.data[off:off + length]
        raise ValueError('unmapped or wrong section: %#x' % va)


def check_pin(target, pin, vtable_bytes=None, slot=None, use=None):
    start, end = pin['start'], pin['end']
    require(start < 0x3800000 and target.fdes.get(start) == end == start + 25, 'complete assigned FDE')
    vtable = pin['vtable']
    header = target.read(vtable, 24, '.data.rel.ro') if vtable_bytes is None else vtable_bytes
    require(header == struct.pack('<QQQ', 0, 0, 1), 'zero-sized visitor vtable')
    edge = target.rela.get(vtable + 24) if slot is None else slot
    require(edge == (8, start), 'vtable RELATIVE must name this exact FDE')
    owner, owner_end = pin['use_fde']
    require(target.fdes.get(owner) == owner_end and owner <= pin['use_site'] < owner_end, 'use-site FDE')
    instruction = target.read(pin['use_site'], 7, '.text') if use is None else use
    require(instruction.hex() == pin['use_hex'] and instruction[:3] == b'\x48\x8d\x15', 'pinned vtable LEA')
    require(pin['use_site'] + 7 + struct.unpack_from('<i', instruction, 3)[0] == vtable, 'vtable use destination')


def compare(source, edges, captured, start, target_literal):
    require(len(source) == len(captured) == 25, 'whole-body extent')
    require(edges == [dict(offset=14, width=4, kind=2, addend=-4, literal_hex=LITERAL.hex())],
            'compiler RELA and literal')
    require(source[14:18] == bytes(4), 'source must retain unplaced compiler operand')
    destination = start + 18 + struct.unpack_from('<i', captured, 14)[0]
    require(destination == LITERAL_VA, 'target literal destination')
    require(target_literal == LITERAL, 'target .rodata literal')
    require(source[:14] == captured[:14] and source[18:] == captured[18:], 'non-relocation bytes')
    return [i for i in range(25) if source[i] != captured[i]]


def negative(label, fn):
    try:
        fn()
    except ValueError as exc:
        print('rejected:', label, '-', exc)
    else:
        raise ValueError('accepted negative control: ' + label)


def main():
    require(sys.argv[1:] in ([], ['--write']), 'usage: verify.py [--write]')
    rust = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(rust == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler identity')
    print(HERE.name, SHA, rust, 'Python', sys.version.split()[0], 'pyelftools', elftools.__version__)
    target = Target()
    pins = json.loads((HERE / 'pins.json').read_text())
    source, edges = build()
    require((source, edges) == build(), 'two clean builds differ')
    print('unplaced compiler body:', source.hex())
    print('compiler relocation:', json.dumps(edges, sort_keys=True))
    rows = []
    literal = target.read(LITERAL_VA, len(LITERAL), '.rodata')
    for pin in pins:
        check_pin(target, pin)
        start = pin['start']
        captured = target.read(start, 25, '.text')
        differences = compare(source, edges, captured, start, literal)
        print(f'{start:#x}: target {captured.hex()}, literal {literal!r}, vtable {pin["vtable"]:#x}, use {pin["use_site"]:#x}')
        bad_target = bytearray(captured)
        bad_target[14] ^= 1
        negative(f'{start:#x} wrong masked destination', lambda: compare(source, edges, bad_target, start, literal))
        negative(f'{start:#x} vtable to interior', lambda: check_pin(target, pin, slot=(8, start + 1)))
        rows.append(dict(start=start, end=start + 25, target_body_sha256=sha(captured),
                         source_sha256=sha(source), raw_equal_bytes=25-len(differences),
                         non_relocation_equal_bytes=21, differing_offsets=differences,
                         relocations=[{k: v for k, v in edges[0].items() if k != 'literal_hex'}],
                         binding=dict(target_literal_va=LITERAL_VA, source_literal_hex=edges[0]['literal_hex'],
                                      target_literal_hex=literal.hex()), **{k:v for k,v in pin.items() if k not in ('start','end')}))
    p = pins[0]
    code = target.read(p['start'], 25, '.text')
    negative('placed target operand', lambda: compare(code, edges, code, p['start'], literal))
    negative('missing relocation', lambda: compare(source, [], code, p['start'], literal))
    negative('different source literal', lambda: compare(source, [dict(edges[0], literal_hex=b'struct OtherStat'.hex())], code, p['start'], literal))
    negative('different target literal', lambda: compare(source, edges, code, p['start'], b'struct OtherStat'))
    negative('truncated source', lambda: compare(source[:-1], edges, code, p['start'], literal))
    negative('opcode', lambda: compare(bytes([source[0]^1])+source[1:], edges, code, p['start'], literal))
    negative('vtable size', lambda: check_pin(target, p, vtable_bytes=struct.pack('<QQQ',0,8,1)))
    negative('shifted use site', lambda: check_pin(target, dict(p,use_site=p['use_site']+1)))
    record = dict(target_sha256=SHA, component='risk', symbol=SYMBOL,
                  compiler=rust, source_kind='independently authored diagnostic formatter',
                  windows=rows, new_windows=0, gate_changes=False)
    payload = (json.dumps(record, indent=2, sort_keys=True)+'\n').encode()
    for name, blob in [('body.bin', source), ('records.json', payload)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, 'stale '+name)
    print('7 existing FDEs; 175 bytes; 147 non-relocation bytes equal; all 7 literal operands bound; 22 rejected controls')


if __name__ == '__main__':
    main()
