"""RE-002 #3929. Finite caller placement and held-out pair cleanup for node #115."""
from collections import defaultdict
from pathlib import Path
import hashlib
import json
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

WORK = Path('research/work-items')
BASE = WORK / 'RE-002-i3929-harness-same-extent-wave3/remove-kv-26dfaf0'
GLUE = WORK / 'RE-008-alt-global-votes'
CALLER, PAIR = 0x26dfaf0, 0x26ad1e0
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if hashlib.sha256((BASE / 'replay.py').read_bytes()).hexdigest() != (
        '86e1f39ba1451dd7d55acb2a09af0dba1b1a7d8cbc0a363873c126c9e02cf82f'):
    raise ValueError('review changed parent replay')
previous = runpy.run_path(str(BASE / 'replay.py'))
sha, check, pinned, geometry, compare, place = (
    previous[k] for k in ('sha', 'check', 'pinned', 'geometry', 'compare', 'place'))


def definitions(folder):
    functions = {}
    for path in sorted(folder.glob('probe.probe.*.rcgu.o')):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            check(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', path)
            table = obj.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                sec = obj.get_section(sym['st_shndx'])
                check(sym['st_value'] == 0 and sym['st_size'] == sec['sh_size'], sym.name)
                rels = obj.get_section_by_name('.rela' + sec.name)
                fields = []
                if rels:
                    check(rels.is_RELA() and rels['sh_info'] == sym['st_shndx'], sym.name)
                    for r in rels.iter_relocations():
                        ref = table.get_symbol(r['r_info_sym'])
                        symbol = ref.name or obj.get_section(ref['st_shndx']).name.removeprefix('.text.')
                        fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], symbol))
                candidate = sec.data(), sorted(fields)
                check(functions.setdefault(sym.name, candidate) == candidate, sym.name)
    return functions


def edge(fn, offset):
    name, = [n for i, k, a, n in fn[1] if i == offset and k == 4 and a == -4]
    return name


def compile_graph(folder, old, original):
    caller, fields, (tracker, _), payloads = previous['objects'](folder)
    check(sha(caller) == old['pair_sha256'] and geometry(fields) == old['fields'], 'caller')
    check(sha(tracker) == old['tracking_sha256'], 'tracker')
    fixed = {}
    for i, kind, _, sym in fields:
        if i == 222:
            continue
        role = previous['payload'](payloads, sym) if kind == 2 else sym
        if i == 40:
            check('18remove_kv_tracking17h' in role, role)
            role = 'remove_kv_tracking'
        name, address = old['predictions'][str(i)]
        check(name == role, i)
        fixed[i] = int(address, 16)
    partial = place(caller, CALLER, fields, fixed)
    check(sha(partial) == old['placed_sha256'], 'previous 236-byte comparison')
    funcs = definitions(folder)
    pair_name = edge((caller, fields), 222)
    check('drop_in_place' in pair_name and 'probe..Value' in pair_name, 'caller cleanup')
    pair = funcs[pair_name]
    check(pair[0] == original, 'archived cleanup')
    tree, ring = edge(pair, 27), edge(pair, 39)
    check('btree..map..BTreeMap' in tree and 'vec_deque..VecDeque' in ring, 'container split')
    return (caller, fields), fixed, pair, funcs[tree], funcs[ring], funcs


def replay(folder):
    image = pinned(Path('artifacts/node/115/hl-node'), NODE)
    secs = previous['sections'](image)
    text, = [s for s in secs if s['name'] == '.text']
    index = defaultdict(list)
    bounds = {}
    for f in previous['eh_frame_records'](image, secs)[1]:
        a, b = f['start'], f['end']
        if text['address'] <= a < b <= text['address'] + text['size']:
            check(a not in bounds, 'duplicate FDE')
            bounds[a] = b
            index[b - a].append(a)

    def read(a):
        start = text['offset'] + a - text['address']
        return image[start:start + bounds[a] - a]

    def scan(fn):
        raw, rels = fn
        return sorted(a for a in index[len(raw)]
                      if compare(raw, read(a), geometry(rels))['relocation_qualified'])

    def destination(a, i):
        return a + i + 4 + struct.unpack_from('<i', read(a), i)[0]

    old = json.loads(pinned(BASE / 'comparison.json',
                            'c592844188e005f65a3218af3799b85d61249599e702726c585cd6af3bef4045'))
    glue = json.loads(pinned(GLUE / 'census.json',
                             '2127b7460a2382129e2d558f7c2e2b97b1e88e16a51e177ea3237ecc088d37f4'))
    archive = pinned(GLUE / 'bodies.bin', '4ff508bb79e6acdf523118b9e7c48ddeddeb8e43ca600ddb06287fb00458e881')
    row, = [r for r in glue['windows'] if r['start'] == PAIR]
    original = archive[row['offset']:row['offset'] + 115]
    check(sha(original) == row['body_sha256'] and sha(read(PAIR)) == row['target_body_sha256'], 'pair')
    check(glue['target_sha256'] == old['node_sha256'] == NODE and
          sha(read(CALLER)) == old['target_sha256'], 'parent')
    caller, fixed, pair, short, ring, nested = compile_graph(folder / 'nested', old, original)
    other, second, control, tree, long, opaque = compile_graph(folder / 'opaque', old, original)
    check(caller[0] == other[0] and fixed == second and geometry(pair[1]) == geometry(control[1]),
          'variant difference')
    check(geometry(pair[1]) == [dict(offset=f['offset'], kind=f['type'], width=4, addend=f['addend'])
                               for f in row['relocations']], 'pair fields')
    check(scan(caller) == [CALLER], 'caller count')
    check((len(short[0]), len(tree[0]), len(ring[0]), len(long[0])) == (194, 201, 262, 294),
          'retain both rejected extents')

    # The 115-byte cleanup has repeated copies. Identify the possible sites
    # without inspecting the caller field, then explicitly retain every trial.
    choices = scan(pair)
    check(len(choices) == 11, 'cleanup choices')
    trials = {}
    for va in choices:
        raw = place(caller[0], CALLER, caller[1], {**fixed, 222: va})
        result = compare(raw, read(CALLER), [])
        trials[hex(va)] = dict(sha256=sha(raw), misses=result['raw_difference_offsets'])
    check([k for k, t in trials.items() if not t['misses']] == [hex(PAIR)], 'finite selection')
    check(destination(CALLER, 222) == PAIR, 'observed edge')

    # Predict all five operands from every OTHER lower-half copy. Do not
    # transfer the upper cluster's data to this copy.
    half = text['address'] + text['size'] // 2
    peers = [a for a in choices if a < half and a != PAIR]
    upper = [a for a in choices if a >= half]
    check(len(peers) == len(upper) == 5, 'cluster sizes')

    def common(sites):
        refs = {}
        for i, _, _, _ in pair[1]:
            dest, = {destination(a, i) for a in sites}
            refs[i] = dest
        return refs

    bindings, wrong = common(peers), common(upper)
    check(bindings[69] == bindings[103] == fixed[132] and bindings[111] == fixed[230], 'shared slots')
    check(place(pair[0], PAIR, pair[1], bindings) == read(PAIR), 'pair placement')
    failed = compare(place(pair[0], PAIR, pair[1], wrong), read(PAIR), [])
    check(not failed['raw_equal'] and all(i in range(27, 31) or i in range(39, 43)
                                         for i in failed['raw_difference_offsets']), 'upper control')
    for i, va in bindings.items():
        changed = place(pair[0], PAIR, pair[1], {**bindings, i: va + 8})
        expected = [111, 112] if i == 111 else [i]
        check(compare(changed, read(PAIR), [])['raw_difference_offsets'] == expected, 'binding control')

    # Follow the named ring row through both traversal loops and the unwind
    # guard. In the tree control only the 64-byte row ABI is modeled.
    tree_va, ring_va = bindings[27], bindings[39]
    check((tree_va, ring_va) == (0x247ca00, 0x24f9fc0), 'selected container destinations')
    row_name, = {edge(ring, i) for i in (110, 142, 189, 222)}
    guard = nested[edge(ring, 238)]
    check(edge(guard, 30) == edge(guard, 77) == row_name and 'Amount' in row_name, 'unwind row')
    row_va, = {destination(ring_va, i) for i in (110, 142, 189, 222)}
    guard_va = destination(ring_va, 238)
    check(destination(guard_va, 30) == destination(guard_va, 77) == row_va == 0x24ae690, 'ring target')
    value_name, = [n for n in nested if 'drop_in_place$LT$probe..Voters$GT$' in n]
    value_va = destination(tree_va, 141)
    check(value_va == 0x242ed10 and len(opaque[edge(tree, 141)][0]) == 45, 'opaque control')
    records = {}
    for va, fn, count in [(PAIR, pair, 11), (tree_va, tree, 23), (ring_va, ring, 6),
                          (guard_va, guard, 6), (row_va, nested[row_name], 4),
                          (value_va, nested[value_name], 15)]:
        raw, rels = fn
        sites = scan(fn)
        check(va in sites and len(sites) == count, hex(va))
        comparison = compare(raw, read(va), geometry(rels))
        records[hex(va)] = dict(end=hex(bounds[va]), compiler_sha256=sha(raw),
                                target_sha256=sha(read(va)), fields=geometry(rels),
                                observed=[hex(destination(va, i)) for i, *_ in rels],
                                comparison=comparison, candidates=list(map(hex, sites)))
    check(nested[row_name][0] != nested[value_name][0], 'row and value are distinct')
    for a, b, fn in [(value_va, row_va, nested[value_name]), (row_va, value_va, nested[row_name])]:
        check(not compare(fn[0], read(b), geometry(fn[1]))['relocation_qualified'], 'swapped entry')
        check(destination(a, 151) == 0x244be40 and destination(a, 199) == 0x24726c0,
              'shared inner helpers')
        check(destination(a, 233) == fixed[132] and destination(a, 266) == fixed[230]
              and destination(a, 272) == fixed[236], 'inner slots')
    row_fn, value_fn = nested[row_name], nested[value_name]
    for site in (151, 199):
        check(edge(row_fn, site) == edge(value_fn, site), 'common compiler edges')
    next_fn = nested[edge(row_fn, 151)]
    drop_fn = nested[edge(row_fn, 199)]
    check(len(next_fn[0]) == 958 and len(read(0x244be40)) == 938, 'inner iterator extent')
    inner = compare(drop_fn[0], read(0x24726c0), geometry(drop_fn[1]))
    check(inner['non_relocation_difference_offsets'] ==
          [67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507], 'inner drop')
    return dict(target_sha256=NODE, caller=hex(CALLER), compiler_sha256=sha(caller[0]),
                eligible={n: len(index[n]) for n in (100, 115, 201, 240, 262, 276)},
                caller_trials=trials, lower_witnesses=list(map(hex, peers)),
                held_out_bindings={i: hex(v) for i, v in bindings.items()}, upper_control=failed,
                extent_misses={'nested_tree': [len(short[0]), sha(short[0])],
                               'opaque_ring': [len(long[0]), sha(long[0])],
                               'inner_iterator': [len(next_fn[0]), sha(next_fn[0])]},
                inner_drop_control=dict(compiler_sha256=sha(drop_fn[0]),
                                        target_sha256=sha(read(0x24726c0)), comparison=inner),
                records=records)


if __name__ == '__main__':
    print(json.dumps(replay(Path(sys.argv[1])), indent=2, sort_keys=True))
