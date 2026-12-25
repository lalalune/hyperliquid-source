#!/usr/bin/env python3
"""Static placement from compiler inputs, outside calls/data, and unwind starts."""
from bisect import bisect_right
import json
from pathlib import Path
import struct
import sys

from extract import uw
from image import DIGEST, GROUP, Outside, at_target, check, one, sha, word

HERE = Path(__file__).resolve().parent
OBJECTS = 'ceea8117dc752f716ff29f5e8314d6cf7839da2a58a3d30ce31f665d68e7003a'
WITNESSES = '158c61e50c9a9b88b18f9b83cfdc7ad5154ee89a79293a1c7b6e9bc682f3ecec'
COMPILER = '59807616e1fa2540724bfbac14d7976d7e4a3860'


def load(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, 'changed input ' + path.name)
    return json.loads(data)


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


def successor(ordered, address):
    return ordered[bisect_right(ordered, address)]


def resolve_data(img, record):
    if 'literal' in record:
        return img.literal(record['literal'].encode())
    suffix = record['file'].split('/library/', 1)[1]
    path = ('/rustc/' + COMPILER + '/library/' + suffix).encode()
    return img.locations(path, record['line'], record['column'])


def outside_call(img, va, f):
    check(f['kind'] in (2, 4) and f['addend'] == -4, 'unsupported outside edge')
    pc = va + f['offset']
    i = one(ins for ins in img.code(va) if ins.address + ins.size == pc + 4)
    check(i.mnemonic in (('call', 'jmp') if f['kind'] == 4 else ('lea',)), 'outside edge opcode')
    return at_target(img.at(pc, 4), pc, 0)


def only_unused(candidates, incoming):
    return one(v for v in candidates if not incoming[v])


def slot(img, va):
    return one(k for k in img.got if img.dyn.get(k) == va)


def resolve_external(img, witnesses, sym, kind):
    if kind == 4:
        return img.plt[sym]
    check(kind == 9, 'expected GOT or PLT')
    if sym in witnesses:
        return slot(img, witnesses[sym]['witness_start'])
    return one(k for k in img.got if img.imports.get(k) == sym)


def resolve_sorter(img, candidates, field, cleanups):
    return one((va, to) for va in candidates
               if (to := outside_call(img, va, field)) in cleanups)


def resolve(obj, img):
    funcs = obj['functions']
    anchors = obj['anchors']
    # Only *sets* of starts and of input section identities enter the assignment.
    # Every one of these seven text strides is distinct.
    roots = {}
    for key in sorted(obj['roots'].values()):
        width = len(bytes.fromhex(funcs[key]['text']))
        roots[key] = one(v for v in GROUP if successor(img.ordered, v)-v == (width+15) & ~15)
    check(set(roots.values()) == set(GROUP), 'text stride bijection')
    resolved = roots.copy()
    matches = {key: img.matches(bytes.fromhex(v['text']), [f['offset'] for f in v['fields']])
               for key, v in funcs.items() if key not in roots}
    data = {k: resolve_data(img, r) for k, r in obj['constants'].items()}
    incoming = img.incoming({v for m in (matches, data) for vs in m.values() for v in vs})
    for k, vs in matches.items():
        if len(vs) == 1:
            resolved[k] = one(vs)

    # A local drop thunk distinguishes identically shaped driftsort instances.
    sorter = one(k for k in matches if 'driftsort_main' in funcs[k]['symbol'])
    cleanup = one(f for f in funcs[sorter]['fields'] if f.get('section') in funcs)
    key = cleanup['section']
    resolved[sorter], resolved[key] = resolve_sorter(img, matches[sorter], cleanup, matches[key])

    # With these callers hidden, two otherwise ambiguous local callees (Vec
    # cleanup and outer dying_next) each have one unused compatible copy.
    for k, vs in matches.items():
        if k not in resolved:
            resolved[k] = only_unused(vs, incoming)
    # Check independence of these choices in the enclosing object layout.
    outer = one(k for k in matches if 'dying_next' in funcs[k]['symbol'] and len(matches[k]) > 1)
    inner = one(k for k in matches if 'dying_next' in funcs[k]['symbol'] and
                k.split(':')[0] == outer.split(':')[0] and k != outer)
    check(successor(img.ordered, resolved[outer]) == resolved[inner], 'dying_next adjacency')
    vec = one(k for k in matches if matches[k] == matches[key] and k != key)
    collector = one(k for k in roots if any(f.get('section') == vec for f in funcs[k]['fields']))
    check(successor(img.ordered, roots[collector]) == resolved[vec], 'collector cleanup adjacency')

    # Both disjoint Rust navigators have the same location sections as the
    # hidden probe functions. Other repeated data have one unreferenced copy.
    siblings = {}
    for k, choices in data.items():
        uses = [(resolved[role], f) for role in (outer, inner) for f in funcs[role]['fields']
                if f.get('section') == k]
        if uses:
            check(len(uses) == 2, 'two sibling edges')
            resolved[k] = one({outside_call(img, va, f) for va, f in uses})
            check(resolved[k] in choices, 'sibling target must match compiler Location')
            siblings[k] = [[va, f['offset']] for va, f in uses]
        elif len(choices) == 1:
            resolved[k] = one(choices)
        else:
            resolved[k] = only_unused(choices, incoming)
    # Cross-check consecutive surviving object constants, retaining original
    # section order (including data 240:77 before 1538:13).
    for location in (False, True):
        ordered = sorted((k for k, c in obj['constants'].items() if k not in siblings and
                          ('file' in c) == location and len(data[k]) > 1),
                         key=lambda k: int(k.split(':')[1]))
        check(len(ordered) == (4 if location else 2), 'bulk constants')
        for a, b in zip(ordered, ordered[1:]):
            size = 24 if location else len(obj['constants'][a]['literal'])
            check(resolved[b] == resolved[a]+size, 'bulk data adjacency')

    # Verify independently compiled outside edges into the group.
    direct = []
    for k in anchors.values():
        for f in funcs[k]['fields']:
            child = f.get('section')
            if child not in roots:
                continue
            to = outside_call(img, resolved[k], f)
            check(to == resolved[child], 'outside caller disagrees')
            direct.append([resolved[k], f['offset'], to])
    check(len(direct) == 4, 'external compiler call set')
    parent, call = one(incoming[resolved[anchors['collector']]])
    next_ins = [i for i in img.code(parent) if i.address > call and i.mnemonic == 'call'][0]
    drop = one(k for k in roots if 'BTreeMap' in funcs[k]['symbol'] and
               k.startswith('probe') and 'Drop$GT$4drop' in funcs[k]['symbol'])
    check(next_ins.bytes[0] == 232 and at_target(next_ins.bytes, next_ins.address, 1) == roots[drop],
          'drop after external collector')
    direct.append([parent, next_ins.address-parent+1, roots[drop]])
    # The two duplicated panic literals also immediately precede the first
    # property string in the disjoint collector caller.
    first_literal = one(resolved[k] for k, c in obj['constants'].items()
                        if c.get('literal', '').endswith('old_left_len >= count'))
    literal_end = first_literal + len(b'assertion failed: old_left_len >= count')
    check(any(i.mnemonic == 'lea' and 'rip' in i.op_str and
              at_target(i.bytes, i.address, i.size-4) == literal_end for i in img.code(parent)),
          'property string adjacency')
    return resolved, {
        'text_candidates': matches, 'data_candidates': data,
        'outside_reference_counts': {hex(k): len(v) for k, v in incoming.items()},
        'sibling_location_edges': siblings, 'caller_edges': direct, 'property_string': literal_end,
        'sorter_cleanup_offset': cleanup['offset']}


def exterior_table(img, pos, limit):
    # Parse one complete non-overlapping table from its outside start.
    section = '.gcc_except_table'
    data = img.parts[section]
    base = img.base[section]
    entry = uw.parse_lsda(data, pos-base, limit-base, lambda *_: None)
    n = (len(entry['raw'])+3) & ~3
    check(pos+n <= limit and entry['sites'], 'exterior table extent')
    return img.at(pos, n, section)


def lsda_anchor(img, pos):
    header = img.at(pos, 21, '.eh_frame')
    check(header[16] == 4, 'outside LSDA reference')
    return pos+17+word(header, 17)


def place_unwind(img, roots, funcs):
    # Bracket each consecutive hidden FDE run using both disjoint neighbors.
    # Extra tables in the first gap cannot be charged to the Rust build.
    blocks, notes = {}, {}
    ordered = sorted(roots, key=lambda k: img.starts[roots[k]])
    runs = []
    for key in ordered:
        if not runs or successor(img.frames, img.starts[roots[runs[-1][-1]]]) != img.starts[roots[key]]:
            runs.append([])
        runs[-1].append(key)
    for run in runs:
        index = img.frames.index(img.starts[roots[run[0]]])
        previous, outside = img.frames[index-1], img.frames[index+len(run)]
        anchor = img.at(outside, 21, '.eh_frame')
        left, right = lsda_anchor(img, previous), lsda_anchor(img, outside)
        first = left+len(exterior_table(img, left, right))
        needed = sum(len(funcs[k]['table'])//2 for k in run)
        extra = right-first-needed
        flank = {}
        if extra:
            # Require a whole extra table following the previous FDE's table
            # and an exact duplicate indexed by a preceding disjoint FDE.
            # Also parse the entire remaining suffix as a separate table.
            check(extra > 0, 'insufficient space for compiler tables')
            prefix = exterior_table(img, first, first+extra)
            previous_tables = [lsda_anchor(img, pos) for pos in img.frames[index-8:index]]
            duplicate = one(pos for pos in previous_tables
                            if exterior_table(img, pos, first) == prefix)
            tail_start = first + len(prefix) + needed
            tail = exterior_table(img, tail_start, right)
            check(tail_start + len(tail) == right, 'unexplained residual LSDA space')
            flank = dict(duplicate=duplicate, before=[first, len(prefix)], after=[tail_start, len(tail)])
            first += len(prefix)
        cursor = first
        for key in run:
            va = roots[key]
            fde = img.starts[va]
            end = successor(img.frames, fde)
            cie = outside+4-word(anchor, 4)
            common = bytearray(img.at(cie, 32, '.eh_frame'))
            check(img.dyn[cie+19+word(common, 19)] == 0x5cad7b0, 'Rust personality')
            common[19:23] = bytes(4)
            src = funcs[key]
            check(common == bytes.fromhex(src['unwind']['cie']), 'disjoint CIE')
            table = bytes.fromhex(src['table'])
            lsda = cursor
            cursor += len(table)
            raw = bytearray.fromhex(src['fde'])
            # The last FDE in an LLVM object can contain four extra DW_CFA_nops.
            delta = end-fde-len(raw)
            check(delta in (-4, 0, 4) and (delta >= 0 or raw[-4:] == bytes(4)), 'unexpected FDE gap')
            if delta < 0:
                del raw[delta:]
            else:
                raw.extend(bytes(delta))
            struct.pack_into('<IIi', raw, 0, len(raw)-4, fde+4-cie, va-fde-8)
            struct.pack_into('<i', raw, 17, lsda-fde-17)
            blocks[fde] = (va, '.eh_frame', bytes(raw))
            blocks[lsda] = (va, '.gcc_except_table', table)
            notes[hex(va)] = dict(fde=fde, cie=cie, lsda=lsda, outside_fde=outside, previous_fde=previous,
                                 flank=flank, padding_delta=delta)
    return blocks, notes


def predict(path=HERE/'objects.json', digest=OBJECTS):
    obj = load(path, digest)
    witnesses = {w['symbol']: w for w in load(HERE/'witnesses.json', WITNESSES)}
    img = Outside()
    resolved, trace = resolve(obj, img)
    roots = {k: resolved[k] for k in obj['roots'].values()}
    funcs = obj['functions']
    bodies, fields = {}, {}
    for key, va in sorted(roots.items(), key=lambda item: item[1]):
        raw = bytearray.fromhex(funcs[key]['text'])
        edges = []
        for f in funcs[key]['fields']:
            child, kind, off = f.get('section'), f['kind'], f['offset']
            check(kind in (2, 4, 9) and f['addend'] == -4 and raw[off:off+4] == bytes(4),
                  'compiler input')
            if child is None:
                to = resolve_external(img, witnesses, f['symbol'], kind)
            else:
                to = slot(img, resolved[child]) if kind == 9 else resolved[child]
            struct.pack_into('<i', raw, off, to+f['addend']-va-off)
            edges.append(dict(offset=off, kind=kind, destination=to,
                              source=child or f['symbol']))
        bodies[va] = bytes(raw)
        fields[hex(va)] = dict(section=key, fields=edges)
    blocks, notes = place_unwind(img, roots, funcs)
    trace.update(target_sha256=DIGEST, input_sha256=digest, witnesses_sha256=WITNESSES,
                 withheld=img.hidden, assignments=resolved, functions=fields, unwind=notes)
    return img, bodies, blocks, trace


def files(bodies, blocks, trace):
    return {'placed.bin': b''.join(bodies.values()),
            'unwind.bin': b''.join(blocks[k][-1] for k in sorted(blocks)),
            'prediction.json': dump(trace)}


if __name__ == '__main__':
    output = Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=True)
    view, bodies, blocks, trace = predict()
    for name, data in files(bodies, blocks, trace).items():
        (output/name).write_bytes(data)
        print('frozen', name, len(data), sha(data))
