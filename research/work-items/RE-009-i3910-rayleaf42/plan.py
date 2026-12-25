"""Whole pilot. No registry labels, field values or body comparisons in this step."""
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path
import struct
import sys
from blind import View
from common import (ALL, CREATE, DIGEST, MODELS, OBJ, SHORT, base_inputs, canonical,
                    method, one, place, require, sha, u, unpack_frame)


def copies(v, m):
    b = bytes.fromhex(m['code'])
    offsets = [r[0] for r in m['relocations']]
    require(all(b[x:x+4] == bytes(4) for x in offsets), 'object relocation placeholder')
    return v.copies(b, offsets)


def ptr(v, slot):
    return int(v.image.slots[slot], 16)


def aliases(v):
    # Constructor first, visit second. Both edges come from unaffected callers.
    height = v.refs(0x22a0fa0)
    guard = v.refs(0x46f4560)
    require((height[85], height[114]) == (guard[69], guard[97]), 'height vs guard')
    return {
        'Wide': [height[85], height[114]],
        'Index': [height[149], height[260]],
        'Real': [v.refs(0x3714c70)[2], v.refs(0x3714c80)[2]],
        'Nonzero': [guard[122], guard[161]],
        'other-a': [v.refs(0x459c8f0)[2], v.refs(0x459ca40)[2]],
        'other-b': [v.refs(0x44e8710)[2], v.refs(0x44e8720)[2]],
    }


def endpoints(v):
    pairs = aliases(v)
    fresh = v.refs(0x41f8040)[2]
    results = {}
    direct = {}
    for a in ALL:
        key = MODELS[a]
        if a in SHORT:
            m = OBJ['containers'][key]['pair' if key.startswith('maps') else 'forced']
            require(m['method']['relocations'][0][2] in m['callee']['symbols'], 'callee symbol')
            direct[a] = copies(v, m['callee'])
        elif key in pairs:
            results[a] = pairs[key][int(a not in CREATE)]
        elif a in CREATE:
            results[a] = fresh
        else:
            name = method(a)['relocations'][0][2]
            p = one(copies(v, OBJ['writers'][name]), name)
            results[a] = one((k for k, val in v.image.slots.items() if v.in_section('.got', k)
                              and val == hex(p)), 'unique writer GOT')
    for a, candidates in direct.items():
        if MODELS[a] == 'maps/reserve':
            candidates = [p for p in candidates if 0x6474070 in v.refs(p).values()]
        elif MODELS[a] == 'small/root_0':
            used = v.inbound(set(candidates))
            for at, sites in used.items():
                for site in sites:
                    v.validate(at, site, ('jmp', 'call'))
            candidates = [p for p in candidates if p not in used]
        results[a] = one(candidates, MODELS[a])
    return results


def unwind(v):
    im = v.image
    cie = im.fdes[0x41f8040]['cie']
    seq = v.cie_starts[cie]
    gaps = defaultdict(list)
    for a in ALL:
        k = bisect_left(seq, a)
        gaps[seq[k-1], seq[k]].append(a)
    hdr = im.secs['.eh_frame_hdr']['address']
    order = sorted(v.starts + ALL)
    records = {}
    for (left, right), members in gaps.items():
        at = im.fdes[left]['fde']
        at += len(im._record_bytes(at))
        for a in members:
            f = unpack_frame(method(a)['frame'])
            require(f['cie'] == im._record_bytes(cie) and
                    f['lsda'] is f['types'] is f['personality'] is None, 'compiler CIE')
            tail = u.trimmed(f['cfa'])
            raw = struct.pack('<IIiI', 12+len(tail), at+4-cie, a-at-8, f['range']) + tail
            records[a] = dict(neighbors=[hex(left), hex(right)], cie=hex(cie), fde=hex(at),
                              record=raw.hex(), index=hex(hdr+12+8*bisect_left(order, a)),
                              entry=struct.pack('<ii', a-hdr, at-hdr).hex())
            at += len(raw)
        require(at == im.fdes[right]['fde'], 'predicted FDE gap does not close')
    return records


def pilot(v):
    endpoints_by_method, cfi, inputs = endpoints(v), unwind(v), base_inputs()
    rows = {}
    for a in ALL:
        code, fields = inputs[a]
        k, t, d = one(fields, 'single jump')
        dest = endpoints_by_method[a]
        linked = place(a, code, fields, {k: dest})
        rows[hex(a)] = dict(model=MODELS[a], symbol=method(a)['relocations'][0][2],
                            operand=[k, t, d], destination=hex(dest), code=linked.hex(), unwind=cfi[a])
    return canonical(dict(target=DIGEST, predictions=rows))


if __name__ == '__main__':
    before = None
    for fill in (0, 0xcc):
        raw = pilot(View(base_inputs(), fill))
        require(before is None or raw == before, 'erasure instability')
        print('withheld', len(ALL), 'fill', hex(fill), 'pilot', sha(raw))
        before = raw
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_bytes(raw)
