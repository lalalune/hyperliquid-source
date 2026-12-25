#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-002 #11390. Rebuild paired-map loaders and test nested key widths offline."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
WORK = ROOT / 'work/i11390-pair-b'
ITEMS = HERE.parent
PROBE = ITEMS / 'RE-001-foundation-map-loaders'
MAP = ITEMS / 'RE-001-node115-foundation-l1map-insert-calls/src/l1_map'
INPUTS = [PROBE/'main.rs', ITEMS/'RE-001-foundation-entry-2dba5e0/allocator.rs',
          MAP/'entry.rs', MAP/'mod.rs', ITEMS/'RE-001-foundation-insert-2dc2a60/borrow.py']
RUST = ('rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 '
        '-Coverflow-checks=yes -Ccodegen-units=4 -Csymbol-mangling-version=v0 -Clto=thin '
        '-Clinker=true -Cllvm-args=-import-instr-limit=120 --emit=obj --crate-name=probe main.rs')
CASES = {
    0x4cccd80: (0x4c329a0, [(0x5168f60, 0x516904f), (0x516b470, 0x516b549)]),
    0x4d12930: (0x4c31a90, [(0x516a0c0, 0x516a199), (0x516cfe0, 0x516d0cf)]),
}
DRAINS = [0x51dfbc0, 0x51dda90]


def build(path, a=32, b=20):
    dest = path/'base/src/l1_map'
    dest.mkdir(parents=True)
    for f in INPUTS[1:4]:
        ((dest if f.parent == MAP else path)/f.name).write_bytes(f.read_bytes())
    subprocess.run([sys.executable, '-B', str(INPUTS[-1])], cwd=path, check=True)
    src = INPUTS[0].read_text()
    for name, old, new in [('Validator', 32, a), ('CValidator', 20, b)]:
        tag = f'struct {name}([u8; {old}]);'
        assert src.count(tag) == 1
        src = src.replace(tag, tag.replace(str(old), str(new)))
    (path/'main.rs').write_text(src)
    subprocess.run(['taskset', '-c', str(max(os.sched_getaffinity(0))), *RUST.split()],
                   cwd=path, check=True)
    objects = {p.name: p.read_bytes() for p in sorted(path.glob('probe.probe.*.rcgu.o'))}
    assert len(objects) == 4
    return objects


def extract(objects):
    """Index STT_FUNC definitions and actual RELA records by their ELF section."""
    funcs = {}
    for filename, blob in objects.items():
        assert struct.unpack_from('<HH', blob, 16) == (1, 62)
        sec = sections(blob)
        data = [blob[s['offset']:s['offset']+s['size']] for s in sec]
        names = [s['name'] for s in sec]
        strings = data[names.index('.strtab')]
        syms = [(strings[i:strings.index(0, i)].decode() or names[j], typ & 15, j, val, n)
                for i, typ, _, j, val, n in struct.iter_unpack('<IBBHQQ', data[names.index('.symtab')])]
        rela = {}
        for k, s in enumerate(sec):
            if s['type'] == 4:
                _, j = struct.unpack_from('<II', blob, struct.unpack_from('<Q', blob, 40)[0]+64*k+40)
                rela[j] = [(x, info & 0xffffffff, add, syms[info >> 32][0])
                           for x, info, add in struct.iter_unpack('<QQq', data[k])]
        for name, typ, j, start, size in syms:
            if typ == 2 and j and names[j] == '.text.'+name:
                assert start == 0 and len(data[j]) == size and name not in funcs
                rel = [dict(offset=x, kind=k, addend=add, symbol=sym)
                       for x, k, add, sym in rela.get(j, [])]
                funcs[name] = (data[j], rel, filename)
    return funcs


def select(funcs):
    name, = [n for n in funcs if '9bulk_push' in n]
    return name


def hashes(objects):
    return {f: digest(b) for f, b in objects.items()}


def raw(va, size):
    sec, = [s for s in mapped if s['address'] <= va and va+size <= s['address']+s['size']]
    off = sec['offset']+va-sec['address']
    return node[off:off+size]


def body(va):
    n = frames[va]['end']-va
    assert lo <= va < va+n <= hi
    return raw(va, n)


def decode(va):
    data = body(va)
    lines = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(data, va))
    assert sum(x[1] for x in lines) == len(data)
    return {pc: (n, op, args) for pc, n, op, args in lines}


def callers():
    # Scan rel32 candidates and require complete decode of each containing caller FDE.
    hits = {v: [] for v in CASES}
    p = text['offset']
    while (p := node.find(b'\xe8', p, text['offset']+text['size'])) >= 0:
        site = lo+p-text['offset']
        to = site+5+struct.unpack_from('<i', node, p+1)[0]
        if to in hits:
            hits[to].append(site)
        p += 1
    result = {}
    for v, (_, pairs) in CASES.items():
        assert hits[v] == [site for _, site in pairs]
        result[v] = []
        for start, site in pairs:
            assert decode(start)[site] == (5, 'call', hex(v))
            result[v].append(dict(frame=frames[start], site=site, call_hex=raw(site, 5).hex(),
                                  caller_sha256=digest(body(start))))
    return result


BASE = 'b885d84fed97f282dbb34a0af3e8f3044067e074'


def check_registry(src, rel):
    """Recheck absence at the measured commit, then permit only this exact evidence."""
    def scan(read, historical):
        idx = read('research/byte-windows.json')
        assert idx['targets']['node115']['sha256'] == SHA
        callers, registered = {}, set()
        wanted = {x for _, pairs in CASES.values() for x, _ in pairs}
        evidence = str((HERE/'records.json').relative_to(ROOT))
        for path in [None, *idx['shards']]:
            for w in (read(path) if path else idx).get('windows', []):
                if w['target'] != 'node115':
                    continue
                a, b = w['start'], w['end']
                if any(a < frames[v]['end'] and v < b for v in CASES):
                    assert not historical and a in CASES and a not in registered, w['id']
                    assert b == frames[a]['end'] == a + len(src)
                    assert w['component'] == 'foundation' and w.get('dependency') == 'rust-alloc'
                    assert w['target_body_sha256'] == digest(body(a))
                    source = w['source']
                    assert source['offset'] == 0 and source.get('length', len(src)) == len(src)
                    assert source['body_sha256'] == digest(src)
                    linked = 'research/work-items/RE-002-node115-btree-bulk-far-copies/'
                    index = list(CASES).index(a)
                    if source['path'] == linked + 'bodies.bin':
                        # The second probe registered these complete FDEs independently.
                        assert source['encoding'] == 'binary' and w['evidence'] == linked + 'census.json'
                        assert (ROOT/source['path']).read_bytes()[:len(src)] == src
                        record = read(w['evidence'])['records'][index]
                        assert (record['start'], record['end'], record['source_offset']) == (a, b, 0)
                        assert record['source_body_sha256'] == digest(src)
                        assert record['target_body_sha256'] == digest(body(a))
                        assert [(r['offset'], r['kind'], r['addend'], r['width'])
                                for r in record['relocations']] == [
                            (r['offset'], r['kind'], r['addend'], 4) for r in rel]
                        print(hex(a), 'second probe reproduced all 3539 bytes and 36 relocation sites')
                    else:
                        assert source['path'] == str((HERE/'bulk.hex').relative_to(ROOT))
                        assert source['encoding'] == 'hex' and w['evidence'] == evidence
                    assert w['relocations'] == dict(path=w['evidence'],
                        pointer=['records', index, 'relocations'])
                    registered.add(a)
                if a in wanted:
                    assert b == frames[a]['end'] and digest(body(a)) == w['target_body_sha256']
                    callers[hex(a)] = w['id']
        assert len(callers) == 4
        return callers, len(registered)

    # Stream the historical blobs without checking out a second tree. Live
    # catalogue churn elsewhere does not change this comparison.
    with subprocess.Popen(['git', '--no-lazy-fetch', 'cat-file', '--batch'], cwd=ROOT,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as git:
        def historical(path):
            git.stdin.write(f'{BASE}:{path}\n'.encode())
            git.stdin.flush()
            header = git.stdout.readline().split()
            assert len(header) == 3 and header[1] == b'blob', (BASE, path)
            data = git.stdout.read(int(header[2]))
            assert git.stdout.read(1) == b'\n'
            return json.loads(data)
        callers, _ = scan(historical, True)
        git.stdin.close()
        assert git.wait() == 0
    _, count = scan(lambda f: json.loads((ROOT/f).read_bytes()), False)
    print('registry:', BASE, '0 overlaps, 4 registered callers. Current packet registrations:', count)
    return callers


def destinations(va, target, rel):
    return [va+x+4+struct.unpack_from('<i', target, x)[0] for r in rel for x in [r['offset']]]


def inspect(va, name, funcs):
    src, rel, obj = funcs[name]
    target = body(va)
    assert all(r['kind'] in (2, 4, 9) and r['addend'] == -4 for r in rel)
    metric = compare(src, target, rel)
    assert metric['relocation_qualified'], (hex(va), name)
    edges = destinations(va, target, rel)
    return dict(start=va, end=va+len(src), frame=frames[va], symbol=name, object=obj,
                target_body_sha256=digest(target), source_body_sha256=digest(src),
                comparison=metric, relocations=rel, destinations=[hex(d) for d in edges])


def controls(va, src, rel, edges):
    target = body(va)

    def accepts(b):
        return (len(b) == len(src) and compare(src, b, rel)['relocation_qualified']
                and destinations(va, b, rel) == edges)

    assert accepts(target) and not any(accepts(b) for b in [
        target[:-1], target+b'\0', raw(va-1, len(src)), raw(va+1, len(src))])
    bad = bytearray(target)
    bad[0] ^= 1
    assert not compare(src, bad, rel)['relocation_qualified'] and not accepts(bad)
    for r in rel:
        bad = bytearray(target)
        bad[r['offset']] ^= 1
        assert compare(src, bad, rel)['relocation_qualified'] and not accepts(bad)
    other, = [cleanup for a, (cleanup, _) in CASES.items() if a != va]
    bad = bytearray(target)
    struct.pack_into('<i', bad, 0xdbf, other-va-0xdc3)
    assert compare(src, bad, rel)['relocation_qualified'] and not accepts(bad)
    print(hex(va), 'rejected 4 boundary changes, opcode flip, 36 redirects and peer cleanup', hex(other))


def data_checks(edges, rel):
    strings = {0x913338: b'assertion failed: len > 0', 0x913518: b'assertion failed: old_left_len >= count',
               0x4585c0: b'assertion failed: idx < CAPACITY'}
    loc = {0x649a468: (367, 9), 0x649a5d0: (1538, 13), 0x649a4e0: (698, 9), 0x649a4f8: (240, 77)}
    got = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df490: 0x141e251,
           0x64df4c0: 0x1680cab, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10}
    assert {a for a, r in zip(edges, rel) if r['kind'] == 2} == strings.keys() | loc.keys()
    assert {a for a, r in zip(edges, rel) if r['kind'] == 9} == got.keys() | {0x64df508, 0x64df568}
    table = next(s for s in mapped if s['name'] == '.rela.dyn')
    links = {va: add for va, info, add in struct.iter_unpack('<QQq', raw(table['address'], table['size']))
             if info == 8 and (va in got or va in loc)}
    for va, address in got.items():
        assert links[va] == address and address in frames
    for va, pattern in strings.items():
        assert raw(va, len(pattern)) == pattern
    path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs'
    for va, coords in loc.items():
        assert raw(va, 24) == struct.pack('<QQII', 0, len(path), *coords)
        assert raw(links[va], len(path)) == path
    return {hex(a): hex(v) for a, v in links.items()}


def validate(builds):
    prior = json.loads((PROBE/'census.json').read_bytes())
    assert prior['target_sha256'] == SHA
    refs = {p['start']: p['slots'] for p in prior['peers']}
    assert hashes(builds['a']) == hashes(builds['b']) == prior['objects']
    funcs = extract(builds['a'])
    name = select(funcs)
    src, rel, _ = funcs[name]
    assert len(src) == 3539 and len(rel) == 36
    assert src == (PROBE/'bodies.bin').read_bytes()
    result = dict(target_sha256=SHA, compiler=RUST, objects=hashes(builds['a']),
                  inputs={str(f.relative_to(ROOT)):digest(f.read_bytes()) for f in INPUTS+[PROBE/"census.json", PROBE/"bodies.bin"]},
                  registered_callers=check_registry(src, rel), records=[], helpers={}, controls={})
    sites = callers()
    print('Two clean builds agree on all four probe objects.')
    for va, (cleanup, _) in CASES.items():
        row = inspect(va, name, funcs)
        row.update(callers=sites[va], source_offset=0, instructions=len(decode(va)))
        edges = destinations(va, body(va), rel)
        assert edges == refs[va] and edges[-3] == cleanup and rel[-3]['offset'] == 0xdbf
        row['relative_pointers'] = data_checks(edges, rel)
        for r, dest in zip(rel, edges):
            x, k = r['offset'], r['kind']
            if k == 4:
                assert src[x-1] == 0xe8
                if dest == 0x63f0a50:
                    assert r['symbol'] == '_Unwind_Resume'
                    continue
                label = r['symbol'].removeprefix('.text.')
                helper = inspect(dest, label, funcs)
                assert result['helpers'].setdefault(hex(dest), helper) == helper
            elif k == 2:
                assert src[x-3:x] in (b'\x48\x8d\x3d', b'\x48\x8d\x15')
            else:
                assert src[x-2:x] == b'\xff\x15' or (x == 0x9f8 and src[x-3:x] == b'\x4c\x8b\x2d')
        assert result['helpers'][hex(cleanup)]['destinations'] == [
            '0x59d3350', '0x4c2ba80', '0x4c2ba80', '0x63f0a50', '0x64df4c0']
        print(hex(va), hex(va+len(src)), 'raw', row['comparison']['raw_equal_bytes'],
              '/ 3539, outside relocations', row['comparison']['equal_non_relocation_bytes'],
              '/ 3395, 36 destinations confirmed, calls', [hex(c['site']) for c in sites[va]])
        controls(va, src, rel, edges)
        result['records'].append(row)
    assert len(result['helpers']) == 7
    for pos, va, key in [(0x397, DRAINS[0], '9Validator'), (0x467, DRAINS[1], '10CValidator')]:
        helper = result['helpers'][hex(va)]
        assert key in helper['symbol'] and 'dying_next' in helper['symbol']
        assert any(r['offset'] == pos and r['symbol'] == helper['symbol'] for r in rel)
        helper['source_hex'] = funcs[helper['symbol']][0].hex()
    print('All seven distinct direct non-PLT helper bodies agree outside their own relocations.')
    for mode, changed in [('28-20', 0), ('32-24', 1)]:
        alt = extract(builds[mode])
        code, fields, _ = alt[select(alt)]
        assert code == src
        assert [[r[k] for r in fields] for k in ('offset', 'kind', 'addend')] == [
            [r[k] for r in rel] for k in ('offset', 'kind', 'addend')]
        tests = []
        for i, (va, pos) in enumerate(zip(DRAINS, [0x397, 0x467])):
            sym, = [r['symbol'] for r in fields if r['offset'] == pos]
            assert 'dying_next' in sym and all(refs[a][[1, 3][i]] == va for a in CASES)
            candidate, rs, _ = alt[sym]
            base = result['helpers'][hex(va)]
            assert len(candidate) == len(body(va)) == 938
            if i == changed:
                layout = [(0x456, 0x458, 0x4b8), (0x42a, 0x430, 0x490)][i]
                operands = {a for _, _, _, a in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                            .disasm_lite(candidate, 0)}
                assert {f'ecx, word ptr [rdi + {layout[0]:#x}]', f'eax, {layout[1]:#x}',
                        f'esi, {layout[2]:#x}'} <= operands
            metric = compare(candidate, body(va), rs)
            assert metric['relocation_qualified'] == (i != changed)
            tests.append(dict(start=va, symbol=sym, candidate_hex=candidate.hex(), relocations=rs,
                              comparison=metric, target_body_sha256=base['target_body_sha256']))
            print(mode, 'identical outer object section,', hex(va), 'drain mismatches outside candidate fields',
                  len(metric['non_relocation_difference_offsets']))
        result['controls'][mode] = dict(objects=hashes(builds[mode]), outer_sha256=digest(code), tests=tests)
    return result, src


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions required')
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    node = NODE.read_bytes()
    assert digest(node) == SHA
    print(HERE.name, 'node #115', SHA)
    secs = sections(node)
    mapped = [s for s in secs if s['flags'] & 2 and s['type'] != 8]
    text, = [s for s in mapped if s['name'] == '.text']
    lo = text['address']
    hi = lo+text['size']
    frames = {f['start']: f for f in eh_frame_records(node, secs)[1]}
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(WORK)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        builds = {mode: build(Path(tmp)/mode, *dims) for mode, dims in
                  [('a', (32, 20)), ('b', (32, 20)), ('28-20', (28, 20)), ('32-24', (32, 24))]}
        doc, code = validate(builds)
    for file, data in [('records.json', (json.dumps(doc, indent=1)+'\n').encode()), ('bulk.hex', code.hex().encode()+b'\n')]:
        if args.record:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(digest(data), file)
