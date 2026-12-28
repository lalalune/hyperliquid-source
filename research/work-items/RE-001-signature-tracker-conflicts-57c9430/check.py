#!/usr/bin/env python3
"""RE-001: compare the hash signature conflict lookup with node #115.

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
# Compiled function -> (target start, its callee that differs between the twins).
MATCHED = [(0x57c9430, 'a57c9430', 0x5ba1640), (0x57c96c0, 'a57c96c0', 0x5b71f70)]
# The order of the direct calls and of the one GOT import in both bodies.
SEARCH_TREE, RING_KEY, RING_DIGEST = 0x4d380a0, 0x57f7210, 0x57f93d0
ORDER = [('search_tree', SEARCH_TREE), ('binary_search_by', RING_KEY), ('memcmp', 0x64dfb50),
         ('binary_search_by', RING_DIGEST), ('from_iter', None)]
FLAGS = '-C save-temps -C llvm-args=-import-instr-limit=75'
sha = lambda b: hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert sha(self.data) == NODE_SHA, 'target SHA-256'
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


class Object:
    def __init__(self, path):
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: list(s.iter_relocations()) for s in self.elf.iter_sections('SHT_RELA')}
        self.funcs = {(s['st_shndx'], s['st_value']): s for s in self.syms.iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC'}

    def name(self, r):
        sym = self.syms.get_symbol(r['r_info_sym'])
        if sym['st_shndx'] == 'SHN_UNDEF' or sym['st_info']['type'] == 'STT_FUNC':
            return sym.name
        return self.funcs[sym['st_shndx'], sym['st_value'] + r['r_addend'] + 4].name

    def body(self, sym):
        index, lo, size = sym['st_shndx'], sym['st_value'], sym['st_size']
        rows = sorted(((r['r_offset'] - lo, r) for r in self.relas.get(index, []) if lo <= r['r_offset'] < lo + size),
                      key=lambda x: x[0])
        return self.elf.get_section(index).data()[lo:lo + size], rows


def functions(deps):
    """Every defined function of the post-ThinLTO probe objects."""
    out = {}
    for path in sorted(deps.glob('signature_pair_probe-*.o')):
        if path.open('rb').read(4) == b'\x7fELF':
            f = Object(path)
            # Merged functions have several names at one address, so go through all symbols.
            out.update({s.name: (f, s) for s in f.syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'})
    return out


def build(directory):
    directory.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory.resolve()), RUSTFLAGS=FLAGS,
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='4')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline',
                    '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')], check=True, env=env)
    defined = functions(directory / 'x86_64-unknown-linux-gnu/release/deps')
    found = {}
    for start, name, _ in MATCHED:
        body, rows = defined[name][0].body(defined[name][1])
        relocations = [{'offset': at, 'kind': r['r_info_type'], 'addend': r['r_addend'], 'width': 4,
                        'to': defined[name][0].name(r)} for at, r in rows]
        found[start] = (name, body, relocations)
    return found, defined


def callees(target, found, defined):
    """Compare each compiled callee with the target function the call must reach.

    The two searches must be equal. The collector is only reported: this build inlines
    BTreeMap's iterator step into it and the target does not."""
    for start, _, collect in MATCHED:
        for r, (name, at) in zip(found[start][2], ORDER):
            if name == 'memcmp':
                continue
            at = at or collect
            f, sym = defined[r['to']]
            body, rows = f.body(sym)
            want = target.at(at, target.ends[at] - at)
            rows = [{'offset': o, 'kind': x['r_info_type'], 'addend': x['r_addend'], 'width': 4} for o, x in rows]
            same = len(body) == len(want) and compare(body, want, rows)['relocation_qualified']
            print(f"{start:#x} callee {at:#x} compiled {len(body)} B target {len(want)} B: "
                  f"{'equal outside fields' if same else 'differs'}")
            assert same or name == 'from_iter', r['to']


def destinations(target, start, body, rows):
    """Every relocated field must lead to the function named at that place."""
    collect = next(m[2] for m in MATCHED if m[0] == start)
    assert len(rows) == len(ORDER)
    for r, (name, at) in zip(rows, ORDER):
        va = start + r['offset']
        reached = va + 4 + struct.unpack('<i', target.at(va, 4))[0]
        assert r['addend'] == -4 and name in r['to'] and reached == (at or collect), (hex(va), r['to'], hex(reached))
        assert name != 'memcmp' or target.dyn[reached] == 'memcmp', hex(va)


def verify(target, doc, bodies):
    assert [w['start'] for w in doc['windows']] == [m[0] for m in MATCHED]
    for w in doc['windows']:
        start, end = w['start'], w['end']
        assert target.ends[start] == end, 'extent is not a complete FDE'
        at = w['source']['offset']
        body = bodies[at:at + end - start]
        want = target.at(start, end - start)
        assert sha(body) == w['source']['body_sha256'] and sha(want) == w['target_body_sha256']
        r = compare(body, want, w['relocations'])
        assert r['relocation_qualified'], hex(start)
        destinations(target, start, body, w['relocations'])
        bad = bytearray(body)
        bad[next(i for i in range(len(bad)) if not any(x['offset'] <= i < x['offset'] + 4 for x in w['relocations']))] ^= 1
        assert not compare(bytes(bad), want, w['relocations'])['relocation_qualified'], 'corruption control'
        print(f"{start:#x} {end - start} B raw-equal {r['raw_equal_bytes']} relocated {r['relocation_bytes']} "
              f"fields {len(w['relocations'])} all destinations resolved")


def main():
    target = Target()
    path, blob = HERE / 'windows.json', HERE / 'bodies.bin'
    if len(sys.argv) == 3:
        found, defined = build(Path(sys.argv[2]))
        callees(target, found, defined)
        if sys.argv[1] == '--build':
            data, rows = b'', []
            for start, _, _ in MATCHED:
                symbol, body, relocations = found[start]
                rows.append({'start': start, 'end': target.ends[start], 'symbol': symbol,
                             'target_body_sha256': sha(target.at(start, target.ends[start] - start)),
                             'source': {'offset': len(data), 'body_sha256': sha(body)}, 'relocations': relocations})
                data += body
            blob.write_bytes(data)
            path.write_text(json.dumps({'target_sha256': NODE_SHA, 'windows': rows}, indent=1) + '\n', encoding="utf-8")
        for w in json.loads(path.read_text(encoding="utf-8"))['windows']:
            _, body, relocations = found[w['start']]
            assert sha(body) == w['source']['body_sha256'] and relocations == w['relocations'], 'rebuild differs'
    verify(target, json.loads(path.read_text(encoding="utf-8")), blob.read_bytes())


if __name__ == '__main__':
    main()
