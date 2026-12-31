#!/usr/bin/env python3
"""Build three committed harnesses and keep what the last open points of the staking list need from their objects. See README.md.

  build.py            build, extract, and require compiled.jsonl, records.json, data.bin and results.json to be reproduced
  build.py --write    write these four files (maintainer step)
  build.py --keep DIR use DIR for the builds and leave the objects there; an existing build in DIR is not repeated

A function counts only if it has the size of the node function and equals it outside its relocation fields. A data object is found through an
operand of such a function: the relocation names the compiled object, the operand of the node gives the address. Nothing is searched by content.
Nothing is fetched, and no harness program or node code is run. New code, MIT.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
ITEMS = HERE.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as registry  # noqa: E402

uc, require = registry.uc, registry.require
TRIPLE = 'x86_64-unknown-linux-gnu'
FILES = ('compiled.jsonl', 'records.json', 'data.bin', 'results.json')
UNWIND = {0x25d9810: 'writers', 0x3691520: 'vote', 0x3c322c0: 'writers', 0x469fe90: 'link'}
READERS = {0x245b570: ('writers', 'foundation', 'vendored-crates'), 0x3691520: ('vote', 'staking', None), 0x469fe90: ('link', 'staking', None)}
# Objects without a window that hold numbers or a jump table which the compiler wrote. Texts are not registered (README).
DATA = {0x4591c0: 'constant loaded by code', 0x4592f0: 'constant loaded by code', 0x5ed154: 'jump table', 0x79dcf8: 'lookup table'}
TEXTS = {0x79d37c, 0x7db46e}
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def commands(name, out):
    """(source folder, commands, pattern of the objects) of one harness, with the options of its own packet."""
    cargo = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--target', TRIPLE, '--target-dir', str(out / 'target')]
    if name == 'vote':
        source = ITEMS / 'RE-001-node115-staking-l1-vote/harness'
        flags = ['-Csave-temps', '-Clinker=true', '-Csymbol-mangling-version=v0', '-Cstrip=debuginfo', '-Awarnings']
        return source, [[*cargo, '--manifest-path', str(out / 'harness/Cargo.toml'), '--', *flags]], f'target/{TRIPLE}/release/deps/*.node115_l1_vote_tracker.*.rcgu.o'
    if name == 'writers':  # built in place: its Cargo.toml has paths into this repository
        source = ITEMS / 'RE-008-node115-agy-staking-batch1/harness'
        return None, [[*cargo, '--manifest-path', str(source / 'Cargo.toml'), '--bin', 'staking-open-writers', '--', '-Csave-temps', '-Clinker=true']], (
            f'target/{TRIPLE}/release/deps/staking_open_writers-*.staking_open_writers.*.rcgu.o')
    source = ITEMS / 'RE-001-node115-staking-link-confirm/harness'
    rustc = ['rustc', '+1.95.0', '--edition=2024', '--target', TRIPLE, '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings', '-Ccodegen-units=16']
    return source, [[*rustc, '-Clinker-plugin-lto', '--crate-type=rlib', 'l1.rs'],
                    [*rustc, '-L', '.', '--extern', 'l1=libl1.rlib', '--crate-name=m', '-Clto=thin', '-Csave-temps', '-Clinker=true', 'driver.rs']], 'harness/m.l1.*.rcgu.o'


def build(name, base):
    out = base / name
    source, runs, pattern = commands(name, out)
    if not out.is_dir():
        out.mkdir(parents=True)
        if source:
            shutil.copytree(source, out / 'harness')
        env = dict(os.environ, TMPDIR=str(out), CARGO_INCREMENTAL='0')
        for run in runs:
            subprocess.run(run, cwd=out / 'harness' if source else out, check=True, env=env, stderr=subprocess.DEVNULL)
        for path in out.rglob('*.bc'):
            path.unlink()
    found = sorted(out.glob(pattern))
    require(bool(found), f'{name}: no object')
    return [uc.Object(p.read_bytes()) for p in found]


def fields(obj, section, lo, hi):
    return sorted([at - lo, kind, obj.symbol(sym), add] for at, (kind, sym, add) in obj.relocations(section).items() if lo <= at < hi)


def function(objects, target, start):
    """The compiled function that equals the node function outside its relocation fields; more than one must be the same code."""
    size, hits = target.fdes[start]['end'] - start, []
    code = target.body(start, size)
    for obj in objects:
        for names, section, offset, length in obj.functions():
            if length == size:
                body, masks = obj.body(section, offset, size)
                if uc.same_code(body, masks, code) and obj.relaxed(section, offset, body, code):
                    hits.append((obj, names, section, offset, body))
    require(bool(hits), f'{start:#x}: no compiled function equals it')
    require(len({sha(h[4]) for h in hits}) == 1, f'{start:#x}: compiled functions with different code')
    return hits[0]


def record(objects, target, start, build_name):
    """FDE, CIE and exception table as they stand in the object."""
    obj, names, section, offset, _ = function(objects, target, start)
    fde, cie, lsda = raw(obj, section, offset)
    row = {'start': start, 'symbol': re.sub(r'17h[0-9a-f]{16}E', '', names[0]), **{k: v for part in (('fde', fde), ('cie', cie), ('lsda', lsda)) for k, v in packed(obj, *part).items()}, 'build': build_name}
    frame = registry.compiled_frame(row)
    require(registry.frame_digest(frame) == registry.frame_digest(obj.frame(section, offset)), f'{start:#x}: the kept bytes give the record of the object')
    return row


def packed(obj, key, place):
    if place is None:
        return {key: None, key + '_relocations': []}
    section, lo, hi = place
    row = {key: obj.section(section)[lo:hi].hex()}
    if key != 'fde':  # those of the FDE name only the function and its table
        row[key + '_relocations'] = fields(obj, section, lo, hi)
    return row


def raw(obj, section, offset):
    """(section, from, to) of the FDE, its CIE and its exception table."""
    require((section, offset) in obj.frame_places(), 'the function has an FDE')
    at, lo, hi, (cie, _), head = obj._sites[section, offset]
    table = obj.relocations(at).get(lo + 17)
    if table is not None:
        where, first = obj.place(table)
        table = (where, first, len(obj.section(where)))  # one table per section
    return (at, lo, hi), (at, head, head + len(cie)), table


def objects_of(objects, target, start, owner, build_name):
    """Every read-only object without pointers that an operand of the function names, compared with the node."""
    obj, _, section, offset, body = function(objects, target, start)
    code, out = target.body(start, len(body)), {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = [(i.address, i.size) for i in md.disasm(code, start)]
    for at, (kind, sym, add) in sorted(obj.relocations(section).items()):
        if kind != 2 or not offset <= at < offset + len(body):
            continue
        _, _, home, value, _ = obj.syms[sym]
        if not home or home >= len(obj.sh) or not obj.section_name(home).startswith('.rodata'):
            continue
        at -= offset
        there, here = start + at + 4 + struct.unpack_from('<i', code, at)[0], value + add + 4
        head, name = obj.sh[home], obj.section_name(home)
        merged = head[2] & 0x10 and not head[2] & 0x20  # SHF_MERGE without strings: a constant pool, whose entries the linker places one by one
        lo = here // head[9] * head[9] if merged else 0
        size = head[9] if merged else len(obj.section(home))
        address, data = there - (here - lo), bytearray(obj.section(home)[lo:lo + size])
        cells = 0
        for cell, (how, other, more) in obj.relocations(home).items():
            if lo <= cell < lo + size:
                _, _, to, base, _ = obj.syms[other]
                require(how == 2 and to == section and not cell % 4, f'{address:#x}: only jump-table cells into the function itself')
                struct.pack_into('<i', data, cell - lo, start + base - offset + more - (address + cell - lo))
                cells += 1
        instruction, = [a for a, n in starts if a <= start + at < a + n]
        row = {'address': address, 'size': size, 'section': '.rodata', 'kind': DATA.get(address, 'text'), 'input_section': name[:80], 'build': build_name,
               'component': owner[0], 'dependency': owner[1], 'reached_by': {'function': start, 'instruction': instruction}}
        out.setdefault(address, ({**row, **({'cells': cells} if cells else {})}, bytes(data)))
    return out


def make(base):
    target = uc.load_target()
    built = {name: build(name, base) for name in ('vote', 'link', 'writers')}
    kept = [record(built[b], target, start, b) for start, b in sorted(UNWIND.items())]
    found, texts = {}, {}
    for start, (name, *owner) in READERS.items():
        for address, (row, data) in objects_of(built[name], target, start, owner, name).items():
            if address in DATA:
                found[address] = (row, data)
            elif address in TEXTS:
                texts[address] = (row, data)
    require(set(found) == set(DATA) and set(texts) == TEXTS, 'every wanted object is reached')
    records, blob = [], b''
    for address in sorted(found):
        row, data = found[address]
        require(equal(target, address, data), f'{address:#x}: the compiled object equals the node')
        records.append({**row, 'offset': len(blob), 'sha256': sha(data), 'relocations': []})
        blob += data
    results = {'target_sha256': sha(target.data), 'records': len(records), 'bytes': len(blob), 'pointer_slots': 0,
               'equal_texts_not_registered': [{'address': a, 'size': len(d), 'function': r['reached_by']['function'], 'equal': equal(target, a, d)} for a, (r, d) in sorted(texts.items())]}
    doc = {'target_sha256': results['target_sha256'], 'data_sha256': sha(blob), 'records': records}
    line = lambda x: json.dumps(x, separators=(',', ':'), sort_keys=True) + '\n'  # noqa: E731
    return {'compiled.jsonl': ''.join(map(line, kept)).encode(), 'records.json': line(doc).encode(), 'data.bin': blob, 'results.json': (json.dumps(results, indent=1, sort_keys=True) + '\n').encode()}


def equal(target, address, data):
    at = target._offset('.rodata', address)
    return target.data[at:at + len(data)] == data


def main(argv):
    keep = Path(argv[argv.index('--keep') + 1]).resolve() if '--keep' in argv else None
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
        out = make(keep or Path(d))
    for name in FILES:
        if '--write' in argv:
            (HERE / name).write_bytes(out[name])
        require((HERE / name).read_bytes() == out[name], name + ' is not reproduced')
    print('built 3 harnesses; reproduced', ' '.join(FILES))


if __name__ == '__main__':
    main(sys.argv[1:])
