#!/usr/bin/env python3
"""Form a proposal on a four-function holdout. This stage does not use target body hashes."""
import json
from pathlib import Path
import struct
import sys

from blind import PACKET, WINDOWS, DIGEST, blinded, digest, require
from lookup import Lookup, single


def role(label, helper):
    if 'constant' in helper:
        return {'40000000':'at', '23000000':'hash', 'c0c000':'fmt'}[helper['constant']]
    if label in ('_rjem_malloc','_rjem_sdallocx','_Unwind_Resume','bcmp','memcpy'):
        return label
    # Ignore the numeric suffixes on pre-existing Rust boundary names.
    for pattern, key in [
        ('spot_index_', 'index'), ('spot_lookup_', 'pair'), ('dex_by_name_', 'dex'),
        ('perp_asset_', 'perp'), ('L1Err', 'drop'), ('CharSearcher', 'searcher'),
        ('raw_vec12handle_error', 'raw_vec'), ('panic_in_cleanup', 'panic_in_cleanup'),
        ('fmtcNt', 'Display_char'), ('num3impjNt', 'Display_u64'), ('format_inner', 'format_inner'),
        ('shrink_to', 'shrink'), ('insertion_sort_shift_left', 'insertion'),
        ('4Drop4drop', 'drop_rows'), ('12FromIterator', 'tree'), ('driftsort_main', 'sort')
    ]:
        if pattern in label:
            return key
    require('drop_in_place' in label and 'ReadPrecompile' in label, 'unaccounted compiler symbol')
    return 'deque' if 'VecDeque' in label else 'vector'


def gather(c, builds):
    hits, ten = {}, {}
    for build in builds:
        for label, item in build['helpers'].items():
            key = role(label, item)
            if 'code' in item:
                matches = c.matches(item)
                require(hits.setdefault(key, matches) == matches, 'inconsistent compiler candidates')
        for label, item in build.get('ten', {}).items():
            require(build['helpers'][label]['symbol'] == item['symbol'], 'different ten-unit symbol')
            ten[role(label, item)] = c.matches(item)
    c.evidence['compiler_matches'], c.evidence['map_ten_matches'] = hits.copy(), ten
    for key in ('searcher','Display_char','Display_u64','format_inner','raw_vec','panic_in_cleanup'):
        require(hits[key] == c.anchors[key], 'different independent comparison for ' + key)
    for key in ('index','perp','pair','dex','drop','sort','tree'):
        require(not hits[key], 'unexpected exact disjoint candidate for ' + key)
    hits.update(tree=ten['tree'], sort=c.anchors['sort'])
    return hits


def bindings(c, builds):
    hits = gather(c, builds)
    index, perp = c.asset()
    search, dex, perp_slot, drop = c.chain(perp)
    choices = c.map_chain(hits)
    fmt, pools = c.format_chain()
    out = {}

    def put(key, kind, target, alternatives, reason, inference=False):
        require(target in alternatives and target not in WINDOWS, 'candidate ' + key)
        if kind == 9 and key not in ('memcpy', 'bcmp'):
            require(c.node.pointer[target] in c.elf.fdes, 'non-code slot')
        item = dict(role=key, kind=kind, destination=target, basis=reason, infer_copy=inference,
                    alternatives=sorted(set(alternatives)-{target}))
        if kind == 9:
            item['pointee'] = c.node.pointer.get(target, key)
        require(out.setdefault(key,item) == item, 'conflicting binding ' + key)

    put('index', 4, index, [index], 'PURR/USDC, @/#, 100M and Result tags')
    put('pair', 4, single(c.anchors['pair'],'spot pair'), c.anchors['pair'], 'disjoint spot-number rebuild')
    put('searcher', 4, search, hits['searcher'], 'consecutive disjoint splitter/dex/perp calls')
    put('dex', 9, dex, c.slots(c.anchors['dex']), 'consecutive disjoint splitter/dex/perp calls')
    put('perp', 9, perp_slot, c.slots([perp]), '10k scale, row stride, tags, Location, bcmp and memcpy')
    put('drop', 4, drop, c.anchors['drop'], 'closest disjoint full-chain cleanup agrees with nearest body', True)
    for k in ('memcpy','bcmp'):
        slots = c.node.imports[k]
        put(k, 9, single(slots,k), slots, 'GLOB_DAT import')
    resume = c.node.plt['_Unwind_Resume']
    put('_Unwind_Resume',4,resume,[resume],'dynamic PLT import')
    for k in ('_rjem_malloc','_rjem_sdallocx','raw_vec','panic_in_cleanup'):
        slots = c.slots(c.anchors[k])
        put(k, 9, single(slots,k), slots, 'unique unlinked code and relative GOT')
    for k, target, alts in zip(('at','Display_char','hash','Display_char','Display_u64','fmt','format_inner'),
                               fmt,pools,strict=True):
        put(k, 2 if k in ('at','hash','fmt') else 9, target, alts, 'disjoint paired format arguments')
    for k, pick in choices.items():
        infer = k in ('deque','vector','sort')
        reason = 'single copy with no remaining rel32 or relative data use' if infer else {
            'shrink':'unique unlinked helper', 'tree':'unique same-symbol ten-unit helper',
            'drop_rows':'same callee of all readers and tree', 'insertion':'same callee of tree'}[k]
        if k == 'sort':
            put(k, 9, single(c.slots([pick]),k), c.slots(hits[k]), reason, infer)
        else:
            put(k, 4, pick, hits[k], reason, infer)
    return out


def form(builds, assignments):
    result, data = [], bytearray()
    used = set()
    for build in builds:
        for root in build['roots']:
            start = root['start']
            body = bytearray.fromhex(root['code'])
            require(len(body) == WINDOWS[start] and digest(body) == root['sha256'], 'bad compiler body')
            require(root['masks'] == [[o,4] for o,*_ in root['fields']], 'unexpected mask width')
            rows = []
            for offset, kind, label, addend in root['fields']:
                key = role(label, build['helpers'][label])
                entry = assignments[key]
                used.add(key)
                require(kind == entry['kind'] and addend == -4 and body[offset:offset+4] == bytes(4),
                        'unexpected compiler relocation')
                disp = entry['destination'] + addend - start - offset
                struct.pack_into('<i', body, offset, disp)
                rows.append(dict(offset=offset, kind=kind, width=4, addend=addend, role=key,
                                 displacement=disp, destination=entry['destination']))
            result.append(dict(start=start, length=len(body), source_offset=len(data),
                               placed_sha256=digest(body), fields=rows))
            data.extend(body)
    require([r['start'] for r in result] == list(WINDOWS) and used == set(assignments), 'proposal scope')
    return result, bytes(data)


def main(output, fill='cc'):
    dst = Path(output)
    dst.mkdir(parents=True, exist_ok=True)
    compiled = (PACKET/'compiler.json').read_bytes()
    builds = json.loads(compiled)
    c = Lookup(blinded(int(fill,16)))
    assignments = bindings(c, builds)
    rows, data = form(builds, assignments)
    record = dict(target_sha256=DIGEST, compiler_sha256=digest(compiled),
                  evidence=c.evidence, assignments=assignments, windows=rows, placed_sha256=digest(data))
    (dst/'predictions.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n', encoding="utf-8")
    (dst/'placed.bin').write_bytes(data)
    print('holdout', fill, 'compiler', digest(compiled), 'blinded image', digest(c.elf.data))
    print(len(rows), 'windows', len(data), 'bytes', len(assignments), 'bindings',
          sum(len(r['fields']) for r in rows), 'fields')
    for key, r in sorted(assignments.items()):
        print(key, hex(r['destination']), len(r['alternatives']), 'alternatives', r['basis'])
    print('predictions.json', digest((dst/'predictions.json').read_bytes()))
    print('placed.bin', digest(data))


if __name__ == '__main__':
    main(*sys.argv[1:])
