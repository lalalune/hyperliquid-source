#!/usr/bin/env python3
"""Test ordering evidence with both node callers erased. Never reads another forecast."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

import capstone as cs

from compiler import FIELDS, MODES
from erase import (GROUPS, HERE, TARGET, WITHHOLD, body, digest, disp, elf, load_image,
                   need, relative, section, shape)

CANDIDATES = (0x64531a0, 0x64531c8)
CONSTRUCTOR = 0x2600a90
OUTER = 0x6453298
MARKER = 0x2cf1260
LEAF = 0x2a5f3c0
GROUP = 0x41ae280
LEAF_GOT = 0x64df4f8


def compiler_summary(report):
    need(report['groups'] == digest(GROUPS.read_bytes()), 'groups.rs pin')
    need(report['probe'] == digest((HERE / 'probe.rs').read_bytes()), 'probe.rs pin')
    need(set(report['modes']) == set(MODES), 'trial set')
    template = report['modes']['sibling']['objects'][0]['shape']
    for name, trial in report['modes'].items():
        inversion = name in ('sibling', 'swap')
        files = trial['object_hashes']
        changed = [f for f, (a, b) in files.items() if a != b]
        need(len(files) == 7 and changed == ([trial['owner']] if inversion else []), 'CGU inventory')
        for obj in trial['objects']:
            need(obj['shape'] == template, 'compiler probe shapes')
            pair = obj['callers']
            need(pair[0]['table'] != pair[1]['table'] and pair[0]['methods'] == pair[1]['methods'],
                 'compiler duplicate pair')
            for caller in pair:
                relas = caller['relas']
                need(sorted((int(off), kind, add) for off, (kind, _, add) in relas.items()) == FIELDS,
                     'probe fields')
                need(relas['36'][1] == caller['symbol'], 'probe symbol')
        a, b = [entry['callers'] for entry in trial['objects']]
        delta = [[x['symbol_pos'], x['symbol'], y['symbol']] for x, y in zip(a, b)
                 if x['symbol'] != y['symbol']]
        need(delta == trial['object_delta'] and len(delta) == 2 * inversion, 'object difference')
        need([x['symbol'] for x in a] == [x['symbol'] for x in (b[::-1] if inversion else b)],
             'object marker order')
        for link in (['probe.so', 'full/probe'] if name == 'sibling' else ['probe.so']):
            data = trial[link]
            a, b = data['links']
            need(a['routes'] == b['routes'] and a['field_offsets'] == b['field_offsets'], 'linked layout')
            need(a['tables'] == (b['tables'][::-1] if inversion else b['tables']), 'linked order')
            expected = a['field_offsets'] if inversion else []
            if link == 'full/probe':
                start, end = a['build_id_range']
                need(end-start == 20, 'build ID width')
                expected = list(range(start, end)) + expected
            need([p for p, _, _ in data['delta']] == expected, 'linked difference')
    return template


def pcrel(raw, base, targets):
    # Test the signed disp32 ending at every possible PC. In a 64 KiB block,
    # each destination can have at most two possible high halfwords.
    hits = {a: [] for a in targets}
    for first in range(0, len(raw)-3, 65536):
        last = min(first+65535, len(raw)-4)
        highs = {(a-base-j-4) >> 16 for a in targets for j in (first, last)}
        for hi in highs:
            key = struct.pack('<H', hi & 0xffff)
            i = first + 2
            while (i := raw.find(key, i, last+4)) != -1:
                d = disp(raw, base, i-2)
                if d in hits:
                    hits[d].append(base+i-2)
                i += 1
    return {a: sorted(points) for a, points in hits.items()}


def tables(image, rel):
    """40-byte layout candidates with null or relocated drop and two RELATIVE method pointers."""
    valid = set(image.fdes).union(WITHHOLD)
    s = image.secs['.data.rel.ro']
    lo, hi = s['address'], s['address'] + s['size']
    result = {}
    for field, visit in rel.items():
        a = field - 24
        if not (lo <= a and a+40 <= hi and visit in valid and rel.get(a+32) in valid):
            continue
        if any(a+j in rel for j in (8, 16)) or (a in rel and rel[a] not in valid):
            continue
        p = image._offset('.data.rel.ro', a)
        drop, size, align = struct.unpack_from('<3Q', image.data, p)
        if (drop == 0 or a in rel) and align in (1, 2, 4, 8, 16, 32, 64) and size <= 0x20000:
            result[a] = size, align, visit, rel[a+32]
    return result


def duplicate_pair(vt):
    exact = sorted(a for a, entry in vt.items() if entry == (0, 1, MARKER, LEAF))
    need(tuple(exact) == CANDIDATES, 'distinct marker methods or extra copy')


def check_candidate_users(hits, rel):
    need(not any(hits[a] for a in CANDIDATES), 'exterior marker reference')
    need(not any(CANDIDATES[0] <= p < CANDIDATES[1]+40 for p in rel.values()),
         'exterior marker RELATIVE pointer')


def validate_calls(image, a, expected):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    decoded = {i.address-a: i for i in md.disasm(body(image, a), a)}
    for off, (mnemonic, dest) in expected.items():
        i = decoded[off]
        need(i.mnemonic == mnemonic, 'exterior instruction boundary')
        op = i.operands[-1]
        if op.type == cs.CS_OP_IMM:
            need(op.imm == dest, 'exterior call')
        else:
            need(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP and
                 i.address + i.size + i.disp == dest, 'exterior RIP reference')


def inspect(image, template):
    rel = relative(image)
    vt = tables(image, rel)
    duplicate_pair(vt)
    need(not any(t in rel for t in CANDIDATES), 'marker drop slot')
    need(vt[OUTER] == (8, 8, WITHHOLD[0], CONSTRUCTOR), 'outer table')
    need(vt[0x6451500] == (8, 8, 0x14199b0, 0x14196d0), 'word table')
    need([(a, v) for a, v in rel.items() if v in WITHHOLD] == [(OUTER+24, WITHHOLD[0])],
         'external relocation into withheld code')
    ctor = body(image, CONSTRUCTOR)
    need(shape(ctor, (11, 73)) == template['constructor'] and
         [disp(ctor, CONSTRUCTOR, off) for off in (11, 73)] == [0x64df480, 0x64df498],
         'constructor shape')
    need(WITHHOLD == (CONSTRUCTOR + 80, CONSTRUCTOR + 192), 'caller spacing')
    need(rel[LEAF_GOT] == 0x141a020, 'shared allocation slot')
    need(rel[0x64df480] == 0x6355830 and rel[0x64df498] == 0x141e264, 'allocation slots')

    def same_leaf(visit, leaf):
        init = body(image, leaf)
        return (digest(body(image, visit)) == template['marker'] and
                shape(init, [2]) == template['leaf'] and disp(init, leaf, 2) == LEAF_GOT)

    need(same_leaf(MARKER, LEAF), 'candidate method shapes')
    matches = {}
    excluded = []
    group_size = len(body(image, GROUP))
    starts = sorted(a for a, f in image.fdes.items() if f['end'] == a+101)
    for a in starts:
        code = body(image, a)
        if shape(code, (15, 36, 92)) != template['caller']:
            continue
        word, marker, group = [disp(code, a, off) for off in (15, 36, 92)]
        need(group == GROUP and vt[word][:2] == (8, 8), 'group or first layout')
        if vt[marker][:2] != (0, 1):
            excluded.append([hex(a), hex(marker), *vt[marker][:2], hex(rel.get(marker, 0))])
            continue
        need(word not in rel and marker not in rel and same_leaf(*vt[marker][2:]), 'peer marker methods')
        matches[a] = (word, marker)
    need((len(starts), len(excluded), len(matches), group_size) == (254, 20, 12, 347), 'peer count')

    queries = set(WITHHOLD) | set(CANDIDATES) | {CONSTRUCTOR, OUTER, MARKER, LEAF}
    markers = {t for _, t in matches.values()}
    hits = pcrel(section(image, '.text'), image.secs['.text']['address'], queries | markers)
    check_candidate_users(hits, rel)
    need(hits[OUTER] == [0x2e4a810+123] and hits[CONSTRUCTOR] == [0x22a11e0+84] and
         hits[WITHHOLD[0]] == [] and hits[WITHHOLD[1]] == [0x22a11e0+112], 'incoming routes')
    validate_calls(image, 0x2e4a810, {57: ('lea', 0x6451500), 99: ('lea', 0x6453270),
                                      120: ('lea', OUTER)})
    validate_calls(image, 0x22a11e0, {83: ('call', CONSTRUCTOR), 111: ('call', WITHHOLD[1])})
    dynamic = body(image, 0x2e4a810)
    direct = body(image, 0x22a11e0)
    need(dynamic[120:123] == bytes.fromhex('488d15') and direct[83] == direct[111] == 0xe8,
         'outer LEA and direct calls')
    need(disp(dynamic, 0x2e4a810, 60) == 0x6451500 and
         disp(dynamic, 0x2e4a810, 102) == 0x6453270 and vt[0x6453270][2] == 0x26e6d40,
         'other external tables')
    compounds = []
    need(hits[MARKER] == [] and hits[LEAF] == [0x26e6c90+121, 0x26e6d40+121],
         'direct marker use')
    for a in (0x26e6c90, 0x26e6d40):
        code = body(image, a)
        need(len(code) == 164 and code[120] == code[149] == 0xe8, 'direct sibling')
        got0, got1, ctor2, visit2 = (disp(code, a, off) for off in (61, 91, 121, 150))
        validate_calls(image, a, {59: ('call', got0), 89: ('call', got1), 120: ('call', ctor2),
                                  149: ('call', visit2)})
        need(ctor2 == LEAF and visit2 != MARKER and same_leaf(visit2, ctor2), 'shared leaf')
        compounds.append(dict(start=hex(a), init=hex(rel[got0]), visit=hex(rel[got1]),
                              leaf=hex(ctor2), marker=hex(visit2), raw=digest(code),
                              shape=shape(code, (61, 91, 121, 150))))
    need(len({e['shape'] for e in compounds}) == 1, 'direct sibling shape')
    need(vt[0x6451780] == (0, 1, MARKER, 0x1419df0) and
         vt[0x6437b08] == (0, 1, 0x2707db0, LEAF), 'other marker uses')

    for t in markers:
        expected = [a+36 for a, (_, target) in matches.items() if target == t]
        need(hits[t] == expected, 'peer reuse')
    rows, pairs = [], []
    for a, (w, t) in matches.items():
        incoming = [p for p, x in vt.items() if x[2] == a]
        need(incoming, 'visible peer not table-dispatched')
        rows.append(dict(start=hex(a), raw=digest(body(image, a)), word=hex(w), marker=hex(t),
                         marker_uses=len(hits[t]), table_parents=sorted(map(hex, incoming))))
        if a+112 in matches:
            w2, t2 = matches[a+112]
            if w2 == w and vt[t] == vt[t2] and abs(t-t2) == 40:
                pairs.append(dict(start=hex(a), next=hex(a+112), stride=t2-t,
                                  uses=[len(hits[t]), len(hits[t2])]))
    need([p['stride'] for p in pairs] == [40, -40, -40], 'peer order')
    need(Counter(vt[w][2] for w, _ in matches.values()) == {0x14199b0: 10, 0x141b3c0: 2},
         'word method families')
    table_set = {OUTER, 0x6451500, 0x6453270, 0x6451780, 0x6437b08} | set(CANDIDATES)
    table_set.update(a for pair in matches.values() for a in pair)
    return dict(target=TARGET, withheld=[hex(a) for a in WITHHOLD], fdes101=len(starts),
                visible_peers=rows, other_second_layouts=excluded, adjacent=pairs,
                common_group=dict(address=hex(GROUP), size=group_size), direct_siblings=compounds,
                tables={hex(a): [*vt[a][:2], *map(hex, vt[a][2:])] for a in sorted(table_set)},
                exterior_disp32={hex(a): list(map(hex, hits[a])) for a in sorted(hits)})


def controls(report):
    def reject(f, why):
        try:
            f()
        except ValueError as err:
            need(str(err) == why, f'wrong rejection: {err}')
        else:
            raise ValueError(f'accepted {why}')

    changed = deepcopy(report)
    changed['modes']['sibling']['object_delta'].pop()
    reject(lambda: compiler_summary(changed), 'object difference')
    changed = deepcopy(report)
    changed['modes']['sibling']['full/probe']['delta'].append([1000, 0, 1])
    reject(lambda: compiler_summary(changed), 'linked difference')
    tables = {a: (0, 1, MARKER, LEAF) for a in CANDIDATES}
    duplicate_pair(tables)
    tables[CANDIDATES[1]] = (0, 1, MARKER, 0x1419df0)
    reject(lambda: duplicate_pair(tables), 'distinct marker methods or extra copy')
    # A synthetic word straddling a 64 KiB boundary is a positive scan control.
    raw = bytearray(65550)
    for at, target in zip((65534, 65546), CANDIDATES):
        struct.pack_into('<i', raw, at, target - at - 4)
    hits = pcrel(raw, 0, CANDIDATES)
    need(list(hits.values()) == [[65534], [65546]], 'block edges')
    reject(lambda: check_candidate_users(hits, {}), 'exterior marker reference')
    reject(lambda: check_candidate_users({a: [] for a in CANDIDATES}, {1: CANDIDATES[0]+8}),
           'exterior marker RELATIVE pointer')


def main(record):
    for line in (HERE / 'INPUTS.sha256').read_text().splitlines():
        sha, name = line.split('  ')
        if name == elf.TARGET:
            need(sha == TARGET, 'node pin')
        else:
            need(digest(Path(name).read_bytes()) == sha, 'input drift ' + name)
    compiler = (HERE / 'compiler.json').read_bytes()
    report = json.loads(compiler)
    template = compiler_summary(report)
    controls(report)
    print('Capstone', cs.__version__)
    print('compiler.json', digest(compiler))
    print('5 rejection controls passed plus the disp32 block boundary test')
    data = inspect(load_image(0), template)
    need(inspect(load_image(0xcc), template) == data, 'withholding dependent')
    print('node #115', TARGET)
    print('two erased 101-byte callers, 0x00 and 0xcc fills agree')
    print('254 visible 101-byte FDEs, 32 matching code shapes, 12 word + marker layouts')
    for pair in data['adjacent']:
        print(pair['start'], pair['next'], 'marker stride', pair['stride'], 'uses', *pair['uses'])
    print('0 exterior disp32 references to either marker start, 0 RELATIVE addends in either table')
    print('No order forecast. No field revealed or registered.')
    out = (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()
    if record:
        (HERE / 'peers.json').write_bytes(out)
    need((HERE / 'peers.json').read_bytes() == out, 'target evidence drift')
    print('peers.json', digest(out))


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--record']), 'usage: verify.py [--record]')
    main(sys.argv[1:] == ['--record'])
