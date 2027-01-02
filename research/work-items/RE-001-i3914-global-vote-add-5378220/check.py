#!/usr/bin/env python3
"""RE-001: compare the global vote add of the signature tracker (0x5378220) with #115.

  check.py --build DIR   build harness/ into the fresh directory DIR, write bodies.bin and windows.json
  check.py --rebuild DIR build again into DIR and require the committed bodies, relocations and callees
  check.py               verify the committed bodies, extents and every relocation destination
"""
import hashlib
import io
import json
import os
import re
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
# (#115 start, pattern of the compiled symbol)
MATCHED = [(0x5378220, r'^_RINvMs.*_20signature_pair_probeINtB.*Tracker.*VoteGlobalAction.*E3add')]
# Matched before by other packets. The same source must still give them. Not credited here.
CONTROLS = [(0x368acd0, r'^a368acd0$'), (0x368b9d0, r'^a368b9d0$'), (0x368e2e0, r'^a368e2e0$')]
FLAGS = '-C save-temps -C symbol-mangling-version=v0'
# Several names may lead to one place only for these (bodies LLVM or rustc merged in #115).
SHARED = ()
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

    def reached(self, start, row):
        """Address the field leads to; an import name when it is a GOT slot of one."""
        va = start + row['offset']
        end = va + 4 + struct.unpack('<i', self.at(va, 4))[0]
        if row['kind'] in (9, 41, 42):
            end = self.dyn[end]
        return end if isinstance(end, str) else hex(end)


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}
        self.places = {}
        for s in self.syms.iter_symbols():
            if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE') and s.name:
                self.places.setdefault((s['st_shndx'], s['st_value']), s)

    def rows(self, index, lo, size):
        return sorted((r for r in self.relas.get(index, []) if lo <= r['r_offset'] < lo + size),
                      key=lambda r: r['r_offset'])

    def symbol(self, r):
        """(name, place) a relocation leads to; unnamed constants are called by their section."""
        sym = self.syms.get_symbol(r['r_info_sym'])
        if sym['st_info']['type'] != 'STT_SECTION':
            return sym.name, sym
        index, at = sym['st_shndx'], sym['st_value'] + r['r_addend'] + (4 if r['r_info_type'] in (2, 4, 9) else 0)
        if (index, at) in self.places:
            return self.places[index, at].name, self.places[index, at]
        section = self.elf.get_section(index)
        return f'{section.name}+{at:#x}', {'st_shndx': index, 'st_value': at, 'st_size': section['sh_size'] - at,
                                           'st_info': {'type': 'STT_OBJECT'}}

    def body(self, sym):
        index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
        return self.elf.get_section(index).data()[lo:lo + size], self.rows(index, lo, size)


def functions(deps):
    """Every defined function and constant of the post-ThinLTO probe objects."""
    out = {}
    for path in sorted(deps.glob('*.o')):
        if path.open('rb').read(4) == b'\x7fELF':
            f = Object(path)
            if f.syms is None:
                continue
            for s in f.syms.iter_symbols():
                if s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT') and s['st_shndx'] != 'SHN_UNDEF':
                    out.setdefault(s.name, (f, s))
            for index, rows in f.relas.items():
                if f.elf.get_section(index).name.startswith('.text'):
                    for r in rows:
                        name, s = f.symbol(r)
                        if s['st_shndx'] != 'SHN_UNDEF' and name.startswith(('.rodata', '.data')):
                            out.setdefault(name, (f, s))
    return out


def fields(f, rows, lo):
    return [{'offset': r['r_offset'] - lo, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
             'to': f.symbol(r)[0]} for r in rows]


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='8')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q',
                    '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'release/deps')
    found = {}
    for start, pattern in MATCHED:
        name, = [n for n in defined if re.search(pattern, n)]
        f, sym = defined[name]
        body, rows = f.body(sym)
        found[start] = (name, body, fields(f, rows, sym['st_value']),
                        [{'field': o, 'arms': a} for o, a in sorted(compiled_tables(f, sym).items())])
    target = Target()
    for start, pattern in CONTROLS:
        f, sym = defined[next(n for n in defined if re.search(pattern, n))]
        body, rows = f.body(sym)
        size = target.ends[start] - start
        if not (len(body) == size and compare(body, target.at(start, size), fields(f, rows, sym['st_value']))[
            'relocation_qualified']):
            raise AssertionError('the source no longer gives the sibling instance')
        print(f'control {start:#x} {size} B from the same source: equal outside fields')
    return found, defined


def callees(target, defined, doc):
    """Compare every compiled callee and constant with the #115 item its call reaches. None is credited."""
    out = {}
    for w in doc:
        at_copy = f"{w['start']:#x} "
        for row in w['relocations']:
            name, at = row['to'], row['reached']
            if at_copy + name in out or name not in defined or not at.startswith('0x'):
                continue
            f, sym = defined[name]
            body, rows = f.body(sym)
            at = int(at, 16)
            if sym['st_info']['type'] == 'STT_FUNC':
                size = target.ends[at] - at if at in target.ends else None
                same = size == len(body) and compare(body, target.at(at, size), fields(f, rows, sym['st_value']))['relocation_qualified']
                out[at_copy + name] = f"{at:#x} function, compiled {len(body)} B, target {size} B: {'equal outside fields' if same else 'DIFFERS'}"
            else:
                masked = {k for r in rows for k in range(r['r_offset'] - sym['st_value'], r['r_offset'] - sym['st_value'] + 8)}
                want = target.at(at, len(body))
                diff = {k for k in range(len(body)) if k not in masked and body[k] != want[k]}
                verdict = 'equal outside pointers' if not diff else 'DIFFERS'
                if diff and len(body) == 24 and diff <= set(range(8, 16)):
                    verdict = f"source location with the same line and column {struct.unpack('<II', body[16:])}, other path length"
                out[at_copy + name] = f"{at:#x} constant, {len(body)} B: {verdict}"
    return out


def compiled_tables(f, sym):
    """Jump tables of a compiled function: offset of the lea field -> offsets of the arms."""
    index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
    out = {}
    for r in f.rows(index, lo, size):
        s = f.syms.get_symbol(r['r_info_sym'])
        if not isinstance(s['st_shndx'], int) or not f.elf.get_section(s['st_shndx']).name.startswith('.rodata'):
            continue
        at = s['st_value'] + r['r_addend'] + 4
        cells = {q['r_offset']: q for q in f.relas.get(s['st_shndx'], [])}
        arms, k = [], at
        while k in cells and f.syms.get_symbol(cells[k]['r_info_sym'])['st_shndx'] == index:
            q = cells[k]
            arms.append(f.syms.get_symbol(q['r_info_sym'])['st_value'] + q['r_addend'] - (k - at) - lo)
            k += 4
        if arms:
            out[r['r_offset'] - lo] = arms
    return out


def check_tables(target, w):
    start, end = w['start'], w['end']
    for t in w['jump_tables']:
        field = next(r for r in w['relocations'] if r['offset'] == t['field'])
        at = int(target.reached(start, field), 16)
        cells = struct.unpack(f"<{len(t['arms'])}i", target.at(at, 4 * len(t['arms'])))
        if not ([at + c - start for c in cells] == t['arms']):
            raise AssertionError(('jump table', hex(at)))
        if not (all(0 <= a < end - start for a in t['arms'])):
            raise AssertionError()
    return sum(len(t['arms']) for t in w['jump_tables'])


def verify(target, doc, bodies):
    if not ([w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]):
        raise AssertionError()
    for w in doc['windows']:
        forward, backward = {}, {}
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
        for row in w['relocations']:
            reached = target.reached(start, row)
            if not (row['reached'] == reached):
                raise AssertionError((hex(start), row, reached))
            if not (forward.setdefault(row['to'], reached) == reached):
                raise AssertionError(('one name, two places', row))
            if not (backward.setdefault(reached, row['to']) == row['to'] or row['to'] in SHARED):
                raise AssertionError(('one place, two names', row))
        cells = check_tables(target, w)
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        if not (not compare(bytes(bad), want, w['relocations'])['relocation_qualified']):
            raise AssertionError('corruption control')
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved, "
              f"{len(w['jump_tables'])} jump tables, {cells} equal cells")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found, defined = build(Path(sys.argv[2]))
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _ in MATCHED:
                symbol, body, relocations, tables = found[start]
                end = target.ends[start]
                if not (len(body) == end - start):
                    raise AssertionError((hex(start), len(body), end - start))
                relocations = [dict(row, reached=target.reached(start, row)) for row in relocations]
                rows.append({'start': start, 'end': end, 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, end - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations, 'jump_tables': tables})
                data += body
            blob.write_bytes(data)
            doc = {'target_sha256': NODE_SHA, 'windows': rows, 'callees': callees(target, defined, rows)}
            path.write_text(json.dumps(doc, indent=1) + '\n')
        doc = json.loads(path.read_text())
        for w in doc['windows']:
            _, body, relocations, tables = found[w['start']]
            if not (tables == w['jump_tables']):
                raise AssertionError('jump tables differ')
            if not (sha(body) == w['source']['body_sha256']):
                raise AssertionError('rebuild differs')
            if not (relocations == [{k: v for k, v in r.items() if k != 'reached'} for r in w['relocations']]):
                raise AssertionError()
        if not (callees(target, defined, doc['windows']) == doc['callees']):
            raise AssertionError('callees differ')
        for name, line in doc['callees'].items():
            print(line, name[:130])
    verify(target, json.loads(path.read_text()), blob.read_bytes())


if __name__ == '__main__':
    main()
