#!/usr/bin/env python3
"""revm-bytecode's analyze_legacy, 0x5bde030 of node #115: verify.py [--self-test] [--rebuild] [--write]

Code and blind placement: raw_equal.py (RE-006-node115-transport-4of4-dec24-raw-equal-wave1) with the rules of deep.py
(RE-009-node115-storage-4of4-dec24-raw-equal-wave3). Unwind records: closure.py, kept in unwind/.
Nothing compiled is linked or run; the node is only parsed.
"""
import copy
from pathlib import Path
import re
import shutil
import struct
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3'))
import deep  # noqa: E402

raw_equal = deep.raw_equal
closure = raw_equal.closure
WINDOW = 0x5bde030
VENDOR = closure.ROOT / 'src/node115-db/vendor'
NODE_VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'  # from the panic Locations of #115
# rustc merges the smallest units of a crate first. Three unused modules of this size make it leave the raw_vec helpers
# and BitSpan::elements with analyze_legacy, and Vec::reserve elsewhere. They are a build device, not recovered source.
MODULES, STATEMENTS = 3, 145


def weigh(crate):
    """Append the unused modules to a scratch copy of revm-bytecode; no published line changes."""
    body = ''.join(f'    x = (x ^ {i}) & !(x << 1);\n' for i in range(3, 3 + STATEMENTS))
    lib = (crate / 'src/lib.rs').read_text()
    for n in range(MODULES):
        (crate / f'src/weight{n}.rs').write_text(
            f'//! Unused.\n/// Unused.\npub fn weight(mut x: u64) -> u64 {{\n{body}    x\n}}\n')
        lib += f'\n/// Unused.\npub mod weight{n};\n'
    (crate / 'src/lib.rs').write_text(lib)


def build(out, env):
    """The objects of the final program; the bitcode files next to them have the same suffix."""
    harness, crate, objects = out / 'harness', out / 'revm-bytecode', out / 'objects'
    shutil.copytree(HERE / 'harness', harness)
    shutil.copytree(VENDOR / 'revm-bytecode-41.0.0', crate)
    weigh(crate)
    text = (harness / 'Cargo.toml').read_text().replace('../../../../', f'{closure.ROOT}/')
    old = f'{VENDOR}/revm-bytecode-41.0.0"'
    closure.require(text.count(old) == 1, 'path of revm-bytecode')
    (harness / 'Cargo.toml').write_text(text.replace(old, f'{crate}"'))
    flags = ['-Csave-temps', f'--remap-path-prefix={crate}={NODE_VENDOR}/revm-bytecode',
             f'--remap-path-prefix={VENDOR}/bitvec-1.1.1={NODE_VENDOR}/bitvec']
    deps = closure.cargo(harness, out / 'target', dict(env, CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags)))
    objects.mkdir()
    for path in deps.glob('analyze_legacy-*.o'):
        with path.open('rb') as file:
            if file.read(4) == b'\x7fELF':
                shutil.copy(path, objects)
    return [objects]


class Placer(deep.Placer):
    """deep.py compares a mergeable string section as a whole. Two paths share one here, so compare the text named."""

    def data(self, obj, sec, value, size):
        found, size = super().data(obj, sec, value, size), size or len(obj.section(sec)) - value
        rels = {at - value: r for at, r in obj.relocations(sec).items() if value <= at < value + size}
        if found or not rels or size % 8:
            return found
        raw, texts = obj.section(sec)[value:value + size], {}
        for i, (kind, index, add) in rels.items():
            _, _, home, at, _ = obj.syms[index]
            if kind != raw_equal.placer.ABS64 or not 0 < home < len(obj.sh) or not obj.sh[home][2] & 0x20:  # SHF_STRINGS
                return found
            texts[i] = bytes(obj.section(home)[at + add:]).split(b'\0')[0] + b'\0'
        table, rodata = (self.node.target.secs[n] for n in ('.data.rel.ro', '.rodata'))
        words = np.frombuffer(self.node.data, '<u8', table['size'] // 8, table['offset'])
        ok = np.ones(len(words) - size // 8 + 1, bool)
        for i in range(0, size, 8):
            if i not in rels:
                ok &= words[i // 8:i // 8 + len(ok)] == struct.unpack_from('<Q', raw, i)[0]

        def same(va, text):
            at = (va or 0) - rodata['address']
            return 0 <= at < rodata['size'] and self.node.data[rodata['offset'] + at:][:len(text)] == text
        return [va for va in (table['address'] + 8 * int(j) for j in np.nonzero(ok)[0])
                if all(same(self.node.pointer.get(va + i), text) for i, text in texts.items())]

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        known = [r[4] for r in rows if r[3] == 'content' and OWN in r[2]]
        for r in rows:
            if r[3] == 'near-ref' and OWN in r[2]:
                r[3:5] = ['beside', beside(known, r[5])]
        return rows


def candidates(folders, target, starts, base=closure.candidates):
    """The records of closure.py; the hash in a symbol depends on the scratch path of the crate."""
    found = base(folders, target, starts)
    for row in (r for rows in found.values() for r in rows):
        row['symbol'] = plain(row['symbol'])
    return found


OWN = '.data.rel.ro..Lanon.'  # a table that only its own object names


def beside(known, copies):
    """The linker keeps the tables of an object together: the copy next to every table of it that content places."""
    best = {min(copies, key=lambda v: (abs(v - k), v)) for k in known}
    closure.require(len(best) == 1, 'the tables of the object point to different copies')
    return best.pop()


def verdict(node, row, body):
    """The check of deep.py, after the choice of every beside field was made again."""
    row = dict(row, fields=[dict(f) for f in row['fields']])
    known = [f['value'] for f in row['fields'] if f['rule'] == 'content' and OWN in f['symbol']]
    for f in row['fields']:
        if f['rule'] == 'beside':
            closure.require(beside(known, f['copies']) == f['value'], f"{row['start']}+{f['offset']:#x}: another copy")
            f['rule'] = 'content'
    deep.verdict(node, row, body)


def controls(node, rows, bodies, common=raw_equal.controls):
    common(node, rows, bodies)
    i = next(i for i, f in enumerate(rows[0]['fields']) if f['rule'] == 'beside')
    for name, change in {
            'beside: other equal copy': lambda f: f.update(value=next(v for v in f['copies'] if v != f['value'])),
            'beside: chosen copy left out': lambda f: f['copies'].remove(f['value'])}.items():
        row = copy.deepcopy(rows[0])
        change(row['fields'][i])
        raw_equal.reject(name, node, row, bodies[0])


def plain(name, base=raw_equal.plain):
    """A constant's name also holds a hash of the scratch path of its crate."""
    return re.sub(r'(anon\.)[0-9a-f]{32}(?=\.)', r'\1', base(name))


HARNESSES = {'legacy': (build, 'analyze_legacy')}
WINDOWS = {WINDOW: ('legacy', None, None)}
raw_equal.placer.Placer, raw_equal.plain = Placer, plain
raw_equal.verdict, raw_equal.controls, closure.candidates = verdict, controls, candidates

if __name__ == '__main__':
    (HERE / 'unwind').mkdir(exist_ok=True)
    raw_equal.main(HERE, 'verify', 'foundation', WINDOWS, HARNESSES)
    closure.main(HERE / 'unwind', 'foundation', {WINDOW: 'legacy'}, {'legacy': build})
