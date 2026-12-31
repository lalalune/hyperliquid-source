#!/usr/bin/env python3
"""Rebuild and replay the two #115 freeze admission functions without running the node."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import oracle

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
OLD = HERE.parent
SWITCH = HERE.parents[1] / 'RE-010-node115-dispatch-switches' / 'verify.py'
spec = importlib.util.spec_from_file_location('dispatch_switches', SWITCH)
sw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)
require = sw.require
CHECK, PAIR, TABLE = oracle.CHECK, oracle.PAIR, oracle.TABLE
RUST = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
FLAGS = ['-Cno-prepopulate-passes', '-Cpasses=function(gvn),thinlto-pre-link<O3>',
         '-Ccodegen-units=16', '-Clinker-plugin-lto', '--emit=obj']
LINK = ['-flavor', 'gnu', '-r', '--lto-O3', '--thinlto-jobs=2', '--save-temps',
        '-mllvm', '-trap-unreachable', '-mllvm', '-no-trap-after-noreturn',
        '--lto-newpm-passes=thinlto<O3>,function(gvn)']
# Each row fixes the operand position, ELF kind, requested symbol and linked destination.
FIELDS = {
    CHECK: [(0x211, 2, 'table', TABLE), (0x255, 2, 'table', TABLE),
            (0x292, 41, '4Spot4pair17h', 0x64e7a88), (0x355, 41, 'memcmp', 0x64dfb50),
            (0x3e0, 2, 'location', 0x64768d8), (0x3e6, 41, 'unwrap_failed', 0x64df830),
            (0x3ed, 2, 'location', 0x642fbc0), (0x3f3, 41, 'unwrap_failed', 0x64df830)],
    PAIR: [(0x78, 42, 'memcmp', 0x64dfb50), (0x14d, 42, 'memcmp', 0x64dfb50),
           (0x1f4, 2, 'location', 0x64768d8), (0x1fa, 41, 'unwrap_failed', 0x64df830),
           (0x201, 2, 'location', 0x6476678), (0x20d, 41, 'panic_bounds_check', 0x64df620)],
}
SLOTS = {0x64e7a88: PAIR, 0x64df830: 0x1680c10, 0x64df620: 0x1680cbf}
LOCATIONS = {0x64768d8: ('l1/src/spot_meta.rs', 119, 33),
             0x6476678: ('l1/src/spot_meta.rs', 590, 25),
             0x642fbc0: ('library/alloc/src/collections/btree/navigate.rs', 534, 47)}


def bindings(image):
    relative = image.relative()
    for slot, entry in SLOTS.items():
        require(relative[slot] == entry and image.exact_fde(entry)[0] == entry, hex(slot))
    for va, location in LOCATIONS.items():
        require(image.location(va, relative) == location, hex(va))
    (_, kind, addend, index), = [r for r in image.relocations() if r[0] == 0x64dfb50]
    sym = image.named['.dynsym']['offset'] + index * 24
    start = image.named['.dynstr']['offset'] + struct.unpack_from('<I', image.blob, sym)[0]
    require((kind, addend, image.blob[start:start+7]) == (6, 0, b'memcmp\0'), 'memcmp import')


def extract(obj, name):
    (symbol, idx, value, size), = [s for s in obj.functions if name+'17h' in s[0]]
    text = '.text.' + symbol
    require(obj.sections[idx]['name'] == text and value == 0 and len(obj.data[text]) == size,
            'ELF symbol extent')
    jumps = []
    if name == 'check_frozen':
        table = '.rodata.' + symbol
        require(obj.data[table] == bytes(20), 'table size or implicit addend')
        for off, kind, dest, addend in obj.relocations(table):
            require((off, kind, dest) == (4*len(jumps), 2, text), 'table operand')
            jumps.append(addend-off)
        require(len(jumps) == 5, 'table entries')
    return symbol, obj.data[text], list(obj.relocations(text)), jumps


def build(lld, name):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        directory = Path(tmp)
        if name == 'check_frozen':
            for file in ['main.rs', 'boundary.rs']:
                shutil.copyfile(HERE/file, directory/file)
            subprocess.run([*RUST, '--crate-type=lib', 'boundary.rs'], cwd=directory, check=True)
            args = ['--extern', 'boundary=libboundary.rlib']
        else:
            shutil.copyfile(HERE/'boundary.rs', directory/'main.rs')
            args = ['--cfg', 'pair_root']
        subprocess.run([*RUST, *FLAGS, *args, 'main.rs'], cwd=directory, check=True)
        objects = sorted(f.name for f in directory.glob('main.main.*.rcgu.o'))
        subprocess.run([lld, *LINK, *objects, '-o', 'full.o'], cwd=directory, check=True)
        return extract(sw.Object((directory/'full.o').read_bytes()), name)


def baseline():
    previous = json.loads((OLD/'records.json').read_bytes())
    require(previous['target_sha256'] == sw.SHA, 'previous target')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        shutil.copyfile(OLD/'native.rs', Path(tmp)/'native.rs')
        subprocess.run([*RUST, '--crate-type=lib', '--emit=obj', 'native.rs'], cwd=tmp, check=True)
        obj = sw.Object((Path(tmp)/'native.o').read_bytes())
    result = {}
    for name in ['check_frozen', 'pair']:
        row, = [r for r in previous['builds'] if r['name'] == name]
        symbol, idx, _, length = next(f for f in obj.functions if name+'17h' in f[0])
        body = obj.data[obj.sections[idx]['name']]
        require((length, sw.digest(body)) == (row['length'], row['source_body_sha256']), name)
        result[name] = (row, body)
    return result


def pc(start, data, offset):
    return start + offset + 4 + struct.unpack_from('<i', data, offset)[0]


def analyze(image, start, candidate, prior, original):
    symbol, source, fields, jumps = candidate
    _, end = image.exact_fde(start)
    i = image.offset(start)
    target = image.blob[i:i+end-start]
    require(len(source) == len(target) and sw.digest(target) == prior['target_sha256'], 'extent')
    native = sw.decode(target, start)
    insns = {va + op.size - start - 4: op for va, op in native.items() if 'rip' in op.op_str}
    require(len(insns) == len(fields), 'all RIP references')
    relocs = []
    for row, ref in zip(fields, FIELDS[start], strict=True):
        off, kind, label, addend = row
        offset, expected, role, dest = ref
        require((off, kind, addend) == (offset, expected, -4), 'relocation')
        require(insns[off].mnemonic == {2: 'lea', 41: 'call', 42: 'mov'}[kind], 'operand')
        if role == 'table':
            require(label == '.rodata.' + symbol, 'jump table section')
        elif role == 'location':
            require('anon.' in label, 'panic location')
        elif role == 'memcmp':
            require(label == role, 'import')
        else:
            require(role in label, 'callee')
        require(pc(start, target, off) == dest and source[off:off+4] == bytes(4), 'displacement')
        relocs.append(dict(offset=off, width=4, kind=kind, addend=addend,
                           symbol=label, destination=hex(dest)))
    result = sw.compare(source, target, relocs)
    require(result['relocation_qualified'], 'unexplained differences')
    masks = {r['offset']+n: r for r in relocs for n in range(4)}
    corrupted = bytearray(target)
    for pos in range(len(target)):
        corrupted[pos] ^= 1
        if pos in masks:
            f = masks[pos]
            require(pc(start, corrupted, f['offset']) != int(f['destination'], 16), 'changed operand')
        else:
            require(not sw.compare(source, corrupted, relocs)['relocation_qualified'], 'changed code')
        corrupted[pos] ^= 1
    if start == PAIR:
        old = sw.compare(original, target, prior['relocations'])
        require(old['non_relocation_bytes'] - old['equal_non_relocation_bytes'] == 39,
                'old pair residual')
    return source, dict(symbol=symbol, start=start, end=end, target_sha256=sw.digest(target),
                        source_body_sha256=sw.digest(source), relocations=relocs, comparison=result,
                        mutations=len(target), jumps=jumps)


def main(write):
    image = sw.read_target(sw.NODE.read_bytes())
    bindings(image)
    (ROOT/'work').mkdir(exist_ok=True)
    previous = baseline()
    sysroot = subprocess.check_output(RUST[:2]+['--print', 'sysroot'], text=True).strip()
    lld = Path(sysroot)/'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    source, results = bytearray(), []
    print(sw.SHA)
    for name, start in [('check_frozen', CHECK), ('pair', PAIR)]:
        candidate = build(lld, name)
        require(build(lld, name) == candidate, 'separate builds differ')
        prior, original = previous[name]
        body, row = analyze(image, start, candidate, prior, original)
        row.update(name=name, offset=len(source), previous_length=prior['length'],
                   previous_sha256=prior['source_body_sha256'])
        results.append(row)
        source.extend(body)
        cmp = row['comparison']
        print(name, hex(start), 'baseline', prior['length'], 'rebuilt', len(body),
              'raw', cmp['raw_equal_bytes'], 'fields', len(row['relocations']),
              'residuals', cmp['non_relocation_bytes']-cmp['equal_non_relocation_bytes'])
    table = image.blob[image.offset(TABLE):image.offset(TABLE)+20]
    expected = [CHECK+j for j in results[0]['jumps']]
    check_code = sw.decode(bytes(source[:results[1]['offset']]), CHECK)
    require(len(expected) == 5 and all(va in check_code for va in expected), 'table destinations')
    def destinations(b):
        return [TABLE+n for n in struct.unpack('<5i', b)]
    require(destinations(table) == expected, 'linked jump offsets')
    for pos in range(len(table)):
        changed = bytearray(table)
        changed[pos] ^= 1
        require(destinations(changed) != expected, 'changed jump')
    seen, vectors = oracle.run(image.blob, table)
    require(vectors == (HERE/'vectors.tsv').read_text(), 'interpreted outcomes')
    report = dict(target_sha256=sw.SHA, rust=RUST, flags=FLAGS, link=LINK,
                  slots={hex(k): hex(v) for k, v in SLOTS.items()}, locations=LOCATIONS,
                  table=hex(TABLE), targets=expected, table_mutations=len(table), builds=results,
                  visited=sorted(seen), vectors_sha256=sw.digest(vectors.encode()))
    print(len(seen), 'visited instructions,', len(vectors.splitlines())-1, 'vectors,',
          len(source)+len(table), 'mutations')
    for name, content in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'),
                          ('rebuilt.hex', source.hex()+'\n')]:
        if write:
            (HERE/name).write_text(content)
        else:
            require((HERE/name).read_text() == content, name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)
