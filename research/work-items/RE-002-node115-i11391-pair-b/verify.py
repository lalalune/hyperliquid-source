"""Offline paired Chrono CGU comparison. Run from the repository root, without -O."""
import argparse
import collections
import hashlib
import itertools
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import parse_cie, eh_frame_records

P = Path(__file__).resolve().parent
WORK = Path('work/i11391-pair-b')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [str(i) for i in (*range(1, 33), 64, 256)] + ['bare16']
NAME = re.compile(r'(_ZN[^\s"]+?)17h[0-9a-f]{16}E')
ISO, OFFSET, LOG = 0x162ab10, 0x1629fb0, 0x15a6510


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def elf(path):
    data = path.read_bytes()
    assert data[18:20] == b'\x3e\x00'
    sec = {s['name']: s for s in sections(data)}
    text = sec['.text']
    offset = text['offset'] - text['address']

    def body(va, length):
        assert text['address'] <= va < va+length <= text['address'] + text['size']
        return data[va+offset:va+offset+length]

    def rela(name):
        s = sec[name]
        assert s['type'] == 4
        return struct.iter_unpack('<QQq', memoryview(data)[s['offset']:s['offset']+s['size']])
    return data, sec, body, rela


def targets():
    data, sec, body, rela = elf(Path('artifacts/node/115/hl-node'))
    assert len(data) == 105896032 and digest(data) == SHA
    shard = Path('research/byte-windows/dep-vendored-crates-01.json')
    rows = sorted((w for w in json.loads(shard.read_bytes())['windows']
                   if 0x161de30 <= w['start'] <= 0x162c230), key=lambda w: w['start'])
    names = [NAME.search(w['label'])[1] for w in rows]
    counts = collections.Counter(names)
    [log] = json.loads(Path('research/byte-windows/foundation-log-handle.json').read_bytes())['windows']
    assert log['start'] == LOG
    h = sec['.eh_frame_hdr']['address']
    frame = sec['.eh_frame']
    assert h == sec['.eh_frame_hdr']['offset'] and frame['address'] == frame['offset']
    assert data[h:h+4] == bytes.fromhex('011b033b')
    n, = struct.unpack_from('<I', data, h+8)
    table = {h+a: h+b for a,b in struct.iter_unpack('<ii', data[h+12:h+12+8*n])
             if h+a == LOG or 0x161de30 <= h+a <= 0x162c230}
    records, bodies = [], {}
    for w, name in zip(rows+[log], names+['log_caller']):
        va = w['start']
        f = table[va]
        size, delta, pc, length = struct.unpack_from('<IIii', data, f)
        c = f+4-delta
        assert frame['address'] <= c < f < f+4+size <= frame['address']+frame['size']
        clen, zero = struct.unpack_from('<II', data, c)
        assert zero == 0 and c+4+clen <= f and size >= 12
        assert parse_cie(data, c, c+8, c+4+clen, 0, 0)['fde_encoding'] == 0x1b
        assert f+8+pc == va and va+length == w['end'] and w['target'] == 'node115'
        raw = body(va, length)
        assert digest(raw) == w['target_body_sha256'] and (va == LOG or 'chrono' in name)
        records.append([hex(va), hex(f), length, w['id'], name, digest(raw)])
        if counts[name] == 1:
            bodies[va] = (name, raw)
    assert len(rows) == len(set(w['start'] for w in rows)) == 87 and len(bodies) == 79
    return bodies, records, xrefs(body, rela, {v: v for v in [*bodies, LOG]})


def xrefs(body, rela, addresses):
    slots = {a: v for a,t,v in rela('.rela.dyn') if t == 8 and v in addresses.values()}
    calls = []
    edges = [(0x1627430, 0x162777d, ISO), (0x16297a0, 0x16297b2, 0x1629690),
                            (0x16233b0, 0x162340a, 0x1623280)]
    if LOG in addresses:
        edges += [(LOG, 0x15a6528, 0x1629690), (LOG, 0x15a653a, OFFSET)]
    for caller, at, dst in edges:
        at = addresses[caller]+at-caller
        caller, dst = addresses[caller], addresses[dst]
        code = body(at, 6)
        if code[:2] == b'\xff\x15':
            slot = at+6+struct.unpack('<i', code[2:])[0]
            assert slots[slot] == dst and slots.get(slot+8) != dst
        else:
            code, slot = code[:5], 0
            assert code[0] == 0xe8 and at+5+struct.unpack('<i', code[1:])[0] == dst
        calls.append([hex(caller), hex(at), code.hex(), hex(slot), hex(dst)])
    return calls


def inversions(values):
    return sum(a > b for a,b in itertools.combinations(values, 2))


def measure(path, bodies, masks):
    data, sec, body, rela = elf(path/'probe')
    frames = {f['start']: f['end'] for f in eh_frame_records(data)[1]}
    fields = {a: t & 0xffffffff for a,t,_ in rela('.rela.text')}
    syms = collections.defaultdict(list)
    for line in subprocess.check_output(['nm', '-Sn', path/'probe'], text=True).splitlines():
        words = line.split()
        if len(words) == 4 and words[2] in ('t', 'T') and (m := NAME.match(words[3])):
            syms[m[1]].append((int(words[0],16), int(words[1],16)))
    modules = sorted(path.glob('*.ll'))
    defs = collections.defaultdict(list)
    for i, file in enumerate(modules):
        for j, line in enumerate(file.read_text().splitlines()):
            if line.startswith('define ') and (m := NAME.search(line)):
                defs[m[1]].append((i,j))
    cells, ir, good = [], [], {}
    for va,(name, target) in bodies.items():
        ir.append(defs[name][0] if len(defs[name]) == 1 else None)
        if len(syms[name]) != 1:
            cells.append(None)
            continue
        addr, size = syms[name][0]
        assert frames[addr] == addr + size
        src = body(addr, size)
        if size != len(target):
            cells.append([addr, size])
            continue
        rel = tuple((i, fields[addr+i]) for i in range(size) if addr+i in fields)
        assert all(t in (2,4,9,22,23,41,42) and i+4 <= size for i,t in rel)
        skip = {i+j for i,_ in rel for j in range(4)}
        assert 0 not in skip and len(skip) == 4*len(rel)
        diffs = {i for i,(a,b) in enumerate(zip(src,target)) if a != b}
        cells.append([addr, size, masks.setdefault(rel,len(masks)), len(diffs), len(diffs-skip)])
        if not diffs-skip and size-len(skip) >= 36:
            good[va] = addr
            bad = bytes([target[0]^1])+target[1:]
            assert any(a != b and i not in skip for i,(a,b) in enumerate(zip(src,bad)))
    assert len(set(good.values())) == len(good)
    text = sec['.text']
    result = dict(text_sha256=digest(body(text['address'],text['size'])), modules=len(modules),
                  ir=ir, cells=cells)
    if path.name in ('8', '14', '16', '19'):
        result['calls'] = xrefs(body, rela, good)
        result['witnesses'] = {hex(v): body(good[v], len(bodies[v][1])).hex()
                               for v in (ISO, OFFSET) if v in good}
    return result, good


def collect(root, bodies):
    masks, builds, matches = {}, {}, {}
    for case in CASES:
        builds[case], matches[case] = measure(root/case, bodies, masks)
    return summarize(bodies, list(masks), builds, matches)


def summarize(bodies, masks, builds, matches):
    common = sorted(set.intersection(*(set(m) for m in matches.values())))
    summary = ['case modules IR_unique IR_inv matched raw_equal matched_bytes inv common common_inv ISO']
    for case,b in builds.items():
        m = matches[case]
        ir = [x for x in b['ir'] if x is not None]
        exact = sum(bool(c and len(c)==5 and c[3]==0) for c in b['cells'])
        total = sum(len(bodies[v][1]) for v in m)
        assert set(m) <= set(matches['16'])
        assert (inversions(m.values()) == 0) == (case == '16')
        assert (inversions(ir) == 0) == (case == '16')
        summary.append(' '.join(map(str, [case, b['modules'], len(ir), inversions(ir),
            len(m), exact, total, inversions(m.values()), len(common), inversions(m[v] for v in common),
            int(ISO in m)])))
    assert len(matches['16']) == 67 and len(matches['8']) == 60
    tied = {k for k,m in matches.items() if len(m) == 67}
    assert tied == {'14', '16', '19'}
    assert [k for k in tied if matches[k][OFFSET] < matches[k][ISO]] == ['16']
    swapped = list(matches['16'].values())
    swapped[0], swapped[1] = swapped[1], swapped[0]
    assert inversions(swapped) == 1
    return dict(masks=list(masks), builds=builds, common=list(map(hex,common))), '\n'.join(summary)+'\n'


def replay(bodies, records, calls):
    saved = json.loads((P/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
    assert saved['target'] == SHA and saved['records'] == records and saved['calls'] == calls
    assert saved['order'] == list(map(hex,bodies)) and list(saved['builds']) == CASES
    masks, matches, checked = saved['masks'], {}, 0
    for case,b in saved['builds'].items():
        matches[case] = {}
        for va,c in zip(bodies,b['cells'],strict=True):
            if not c or len(c) != 5:
                continue
            addr, size, key, raw_diff, diff = c
            target = bodies[va][1]
            skip = {i+j for i,_ in masks[key] for j in range(4)}
            assert len(target) == size and 0 not in skip and len(skip) == 4*len(masks[key])
            if not diff and size-len(skip) >= 36:
                matches[case][va] = addr
            if hex(va) in b.get('witnesses',{}):
                src = bytes.fromhex(b['witnesses'][hex(va)])
                changes = {i for i,(a,t) in enumerate(zip(src,target,strict=True)) if a != t}
                assert len(changes) == raw_diff and changes <= skip and diff == 0
                checked += 1
    assert checked == 7
    result, table = summarize(bodies, masks, saved['builds'], matches)
    assert result['common'] == saved['common'] and table == (P/'results.txt').read_text()
    print('Replayed seven linked witness bodies, scores from 35 recorded comparisons and swap control')


def main():
    if not __debug__:
        raise RuntimeError('Run without -O')
    parser = argparse.ArgumentParser()
    parser.add_argument('roots', nargs="*", help='independent build names within work/i11391-pair-b')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(P.name, SHA)
    bodies, records, calls = targets()
    print('Validated 87 Chrono FDEs plus log caller, registry hashes, 79 unique paths, calls', calls)
    if not args.roots and not args.write:
        return replay(bodies, records, calls)
    roots = [(WORK/r).resolve() for r in args.roots]
    assert len(set(roots)) == len(roots) == 2 and all(r.parent == WORK.resolve() for r in roots)
    results, table = collect(roots[0], bodies)
    assert (results, table) == collect(roots[1], bodies)
    print('Two builds agree on all 35 cases, linked .text hashes, symbols, IR positions and masks')
    print(table, end='')
    print('First-byte controls rejected for every match, adjacent swap detected')
    bundle = dict(target=SHA, records=records, calls=calls, order=list(map(hex,bodies)), **results)
    raw = json.dumps(bundle, separators=(',',':')).replace(':{"text_sha256"', ':\n{"text_sha256"')
    raw = raw.replace('],["0x', '],\n["0x')
    for name, value in [('records.json',raw+'\n'), ('results.txt',table)]:
        if args.write:
            (P/name).write_text(value)
        assert (P/name).read_text() == value
        print(name, digest(value.encode()))


if __name__ == '__main__':
    main()
