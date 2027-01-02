#!/usr/bin/env python3
"""RE-001: compare the BOLE reserve update probe with node #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies and relocations
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOCATION = ('l1/src/qtys/mod.rs', 835, 1)
MATCHED = [(0x5a0b300, '6capped6change'), (0x5a0b6e0, '8uncapped6change')]
MISMATCH = (0x2bbf970, '5retry6change')
# GOT slot -> what the compiled symbol must be, and where the target slot leads.
SLOTS = {
    0x64dfaf8: ('__udivti3', 0x63efec0),
    0x64df508: ('memcpy', 'memcpy'),
    0x64e4ea8: ('quantity_alert', 0x4524e40),
}
sha = lambda b: hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.data = NODE.read_bytes()
        if not (sha(self.data) == NODE_SHA):
            raise AssertionError('target SHA-256')
        self.elf = ELFFile(io.BytesIO(self.data))
        self.segs = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in self.elf.iter_segments('PT_LOAD')]
        self.ends = {f['start']: f['end'] for f in fde_extents(self.data)[1] if f['section'] == '.text'}
        self.dyn = {}
        table = self.elf.get_section_by_name('.rela.dyn')
        names = self.elf.get_section(table['sh_link'])
        for r in table.iter_relocations():
            sym = r['r_info_sym']
            self.dyn[r['r_offset']] = names.get_symbol(sym).name if sym else r['r_addend']

    def at(self, va, n):
        off = next(o + va - v for v, z, o in self.segs if v <= va and va + n <= v + z)
        return self.data[off:off + n]

    def location(self, va):
        text = self.dyn[va]
        size, line, col = struct.unpack('<QII', self.at(va + 8, 16))
        return self.at(text, size).rstrip(b'\0').decode(), line, col


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}

    def location(self, sym, addend):
        """Path, line and column of the Location at sym + addend."""
        index = sym['st_shndx']
        at = sym['st_value'] + addend
        size, line, col = struct.unpack_from('<QII', self.elf.get_section(index).data(), at + 8)
        ref = next(r for r in self.relas[index] if r['r_offset'] == at)
        text = self.syms.get_symbol(ref['r_info_sym'])
        start = text['st_value'] + ref['r_addend']
        data = self.elf.get_section(text['st_shndx']).data()
        return [data[start:start + size].rstrip(b'\0').decode(), line, col]


def objects(deps):
    """STT_FUNC bodies with named relocations from the retained post-ThinLTO objects."""
    files = [Object(p) for p in sorted(deps.glob('hl_rv_bin-*.o'))]
    files = [f for f in files if f.syms is not None]
    defined = {s.name: (f, s) for f in files for s in f.syms.iter_symbols()
               if s.name and s['st_info']['bind'] != 'STB_LOCAL' and s['st_shndx'] != 'SHN_UNDEF'}

    def name(f, sym, addend):
        """Function or import name, or the Location stored at referenced private data."""
        if sym['st_info']['type'] != 'STT_SECTION' and 'anon' not in sym.name:
            return sym.name
        if sym['st_shndx'] == 'SHN_UNDEF':
            f, sym = defined[sym.name]
        return f.location(sym, addend + 4)

    out = []
    for f in files:
        for sym in f.syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not any(k in sym.name for _, k in [*MATCHED, MISMATCH]):
                continue
            index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
            rows = [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
                     'to': name(f, f.syms.get_symbol(r['r_info_sym']), r['r_addend'])}
                    for r in f.relas.get(index, []) if lo <= r['r_offset'] < lo + size]
            body = f.elf.get_section(index).data()[lo:lo + size]
            out.append((sym.name, body, sorted(rows, key=lambda r: r['offset'])))
    return out


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS='-C save-temps',
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline',
                    '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    functions = objects(directory / 'x86_64-unknown-linux-gnu/release/deps')
    found = {}
    for start, key in [*MATCHED, MISMATCH]:
        hits = [f for f in functions if key in f[0]]
        if not (len(hits) == 1):
            raise AssertionError((key, len(hits)))
        found[start] = hits[0]
    return found


def destinations(target, start, body, rows):
    """Every relocated field must lead to the same named thing in both images."""
    for r in rows:
        if not (r['addend'] == -4):
            raise AssertionError(r)
        va = start + r['offset']
        reached = va + 4 + struct.unpack('<i', target.at(va, 4))[0]
        if isinstance(r['to'], list):
            if not (tuple(r['to']) == LOCATION == target.location(reached)):
                raise AssertionError((hex(va), r['to']))
        else:
            symbol, leads = SLOTS[reached]
            if not (symbol in r['to'] and target.dyn[reached] == leads):
                raise AssertionError((hex(va), r['to'], hex(reached)))


def verify(target, doc, bodies):
    for w in doc['windows']:
        start, end = w['start'], w['end']
        if not (target.ends[start] == end):
            raise AssertionError('extent is not a complete FDE')
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        if not (sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']):
            raise AssertionError()
        r = compare(body, want, w['relocations'])
        if not (r['relocation_qualified']):
            raise AssertionError(hex(start))
        destinations(target, start, body, w['relocations'])
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        if not (not compare(bytes(bad), want, w['relocations'])['relocation_qualified']):
            raise AssertionError('corruption control')
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found = build(Path(sys.argv[2]))
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations = found[start]
                rows.append({'start': start, 'end': target.ends[start], 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, target.ends[start] - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            path.write_text(json.dumps({'target_sha256': NODE_SHA, 'windows': rows}, indent=1) + '\n')
        for w in json.loads(path.read_text())['windows']:
            _, body, relocations = found[w['start']]
            if not (sha(body) == w['source']['body_sha256'] and relocations == w['relocations']):
                raise AssertionError('rebuild differs')
        start = MISMATCH[0]
        _, body, relocations = found[start]
        want = target.at(start, target.ends[start] - start)
        r = compare(body, want, relocations)
        print(f"{start:#x} not credited: compiled {len(body)} B target {len(want)} B, "
              f"{len(r['non_relocation_difference_offsets'])} differing bytes outside relocations")
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    main()
