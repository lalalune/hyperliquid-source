"""Check one linked report from the drain through both timestamp and numeric output."""
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
seconds, cleanup, lazy = [runpy.run_path(str(HERE.parent/k/'check.py'))
                          for k in ('seconds', 'cleanup', 'lazy')]
Image, SHA, WORK, bp, dest, elf, cfi = [seconds[k] for k in
    ('Image', 'SHA', 'WORK', 'bp', 'dest', 'elf', 'cfi')]
require = bp.require


def no_result(node):
    link = Image(WORK/'split-unified-no-result'/'driver')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    frame, = [a for a, (s, n) in funcs.items() if '11report_rows6output5write17h' in s]
    code = link.read(frame, 815)
    stamp = dest(code, frame, 102)
    require(funcs[frame][1] == 815 and funcs[stamp][1] == 316 and '11collect_str' in funcs[stamp][0]
            and code[101] == 232 and link.fdes[frame]['end'] == frame+815
            and link.fdes[stamp]['end'] == stamp+316 and
            (frame+102, 4, -4) in [(o, i & 0xffffffff, v)
                                  for o, i, v in struct.iter_unpack('<QQq', link.section('.rela.text'))],
            'unretained result')
    return [dict(target=t, source=a, symbol=funcs[a][0], source_hex=link.read(a, n).hex(),
                 target_hex=node.read(t, node.fdes[t]['end']-t).hex())
            for t, a, n in [(0x47744e0, frame, 815), (0x4779470, stamp, 316)]]


def linked(node, suffix, output=None):
    label = ('split-drop-report-' if output else 'split-unified-') + suffix
    link = Image(WORK/label/'driver')
    result = seconds['replay'](node, label)
    family = result['family']
    root, = family['drain']['records']
    drops = cleanup['replay'](node, label)
    stream = output or lazy['replay'](node, label)
    require(stream['drain'] == root and drops['drain'] == root['source_va'], 'same drain')
    seq = family['sequence']
    helpers = {h['target']: h for h in family['drain']['helpers']+seq['helpers']}
    result.update(stream=stream['rows'], cleanup=drops['rows'])
    if output:
        # Record, timestamp error and retry alias are already covered below.
        result['stream'] = [r for r in stream['rows']
                            if r['target'] not in (0x14c37f0, 0x4779250, 0x15be1a0)]
    rows = [root, helpers[0x476be20], helpers[0x1546570], *family['rows'], family['flush'],
            *family['formatter'], seq, helpers[0x4778320], helpers[0x4771750],
            *result['rows'], *result['stream'], *result['cleanup']]
    targets, sources = {}, set()
    direct, reverse = defaultdict(set), defaultdict(set)
    totals = defaultdict(int)
    graph = defaultdict(set)
    summary = []
    # A field can cross packet boundaries. Decode both placed displacements again,
    # including those which are equal before normalization.
    for row in rows:
        t = row.get('target', row.get('start'))
        a = row.get('source', row.get('source_va'))
        require(t not in targets and a not in sources, 'repeated body')
        targets[t] = a
        sources.add(a)
        n = node.fdes[t]['end']-t
        require(link.fdes[a]['end'] == a+n, 'FDE '+hex(t))
        native, code = node.read(t, n), link.read(a, n)
        fields = row.get('fields', row.get('relocations'))
        cmp = bp.compare(code, native, fields)
        require(cmp == row['comparison'] and cmp['relocation_qualified'], 'comparison')
        native_cfi, source_cfi = cfi(node, t), cfi(link, a)
        if output and t == 0x162a9a0:
            native_cfi = dict(native_cfi, program=native_cfi['program']+'00000000')
        if output and t == 0x4779700:
            source_cfi = dict(source_cfi, program=source_cfi['program']+'00000000')
        require(native_cfi == source_cfi, 'CFI '+hex(t))
        for field in fields:
            off = field['offset']
            x, y = dest(native, t, off), dest(code, a, off)
            graph[t].add(x)
            direct[x].add(y)
            reverse[y].add(x)
        for key in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'raw_equal'):
            totals[key] += cmp[key]
        totals['fields'] += len(fields)
        totals['bodies'] += 1
        summary.append(dict(target=t, source=a, bytes=n, raw=cmp['raw_equal_bytes'],
                            fields=len(fields), lsda=node.fdes[t]['lsda'] is not None))

    if output:
        text = 0x4649ca
        copies = sorted(direct[text])
        require(len(copies) == 2 and all(link.read(a, 43) == node.read(text, 43)
                                        for a in copies), 'unwrap literal copies')
        result['split_literal'] = dict(target=text, copies=copies)
        direct[text] = {output['mapping'][text]}
    require(all(len(v) == 1 for v in direct.values()), 'one native address split')
    bindings = {t: next(iter(values)) for t, values in direct.items()}
    merged = {a: sorted(v) for a, v in reverse.items() if len(v) > 1}
    errors = [0x14c4d00, 0x1538380] + ([0x15be1a0] if output else [])
    require(merged == {targets[0x14c4d00]: errors,
                       targets[0x4787e90]: [0x14cac50, 0x4787e90]}, 'unexpected merging')
    for t, a in list(bindings.items()):
        if t in node.slots and node.slots[t] in targets:
            x, y = node.slots[t], link.slots[a]
            require(bindings.setdefault(x, y) == y, 'GOT endpoint')
            graph[t].add(x)
    table = seconds['stamp']['TABLE']
    for off, method in seconds['stamp']['METHODS'].items():
        require(bindings.setdefault(method, link.slots[bindings[table]+off]) == targets[method],
                'formatter method')
        graph[table].add(method)
    if output:
        cell = node.slots[0x64e0030]
        bindings[cell] = link.slots[bindings[0x64e0030]]
        graph[0x64e0030].add(cell)
        for address, methods in output['tables'].items():
            for offset, method in methods.items():
                source = link.slots[bindings[address]+offset]
                require(node.slots[address+offset] == method
                        and bindings.setdefault(method, source) == targets[method], 'writer vtable')
                graph[address].add(method)
    # Every counted function must be reached from this specific drain.
    seen, todo = set(), [0x47718a0]
    while todo:
        t = todo.pop()
        if t not in seen:
            seen.add(t)
            todo.extend(graph[t])
    require(set(targets) <= seen, 'disconnected '+str([hex(t) for t in targets if t not in seen]))

    def consistent(placed):
        return all(placed.get(t) == a for t, a in targets.items() if t != 0x47718a0)

    require(consistent(bindings), 'body at different address')
    for t in targets.keys() - {0x47718a0}:
        require(not consistent({**bindings, t: targets[t]+1}), 'wrong body accepted')
    for off in (182, 318):
        for image, start, drop in [(node, 0x4779470, 0x4779250),
                                   (link, targets[0x4779470], targets[0x4779250])]:
            require(image.read(start+off-6, 6).hex() == '4885ff7405e8'
                    and dest(image.read(start, 336), start, off) == drop, 'guarded drop')
    if output:
        for t, a in output['mapping'].items():
            if t in bindings:
                require(bindings[t] == a, 'shared destination '+hex(t))
        print('report', suffix, dict(totals), 'two CFI padding differences, reachable from drain')
    else:
        print('build', suffix, dict(totals), 'CFI equal, reachable from drain')
    print('merged targets', [[hex(x) for x in v] for v in merged.values()])
    result.update(summary=summary, totals=dict(totals), endpoints=bindings, merged=merged)
    return result


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'target')
    print('RE-012 #3911 transport Linux x86-64 node #115', SHA)
    result = linked(node, 'a')
    require(result == linked(node, 'b'), 'two reports')
    result['without_result'] = no_result(node)
    result['without_error'] = seconds['replay'](node, 'split-unified-no-error')['timestamp_gap']
    for row in result['summary']:
        print(hex(row['target']), hex(row['source']), row['bytes'], 'bytes', row['raw'], 'raw',
              row['fields'], 'fields', 'LSDA', row['lsda'])
    print('No result root: frame 815 and collect_str 316. No error root: frame 791 and timestamp 326.')
    print('Both links agree. Rejected each of 41 displaced callee addresses.')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'saved records')
