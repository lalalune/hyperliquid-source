"""RE-010 #3917. Compare three withdrawal map promotion and ring growth paths."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

import policy
import withdrawal as w
from withdrawal import HERE, ROOT, Image, digest, require, reject, relocs, v

TRACKER = 0x368c5b0
# Entry, occupied/default insertion, promotion, sort slot, ring insertion,
# wrap copy, deque growth slot and destination, raw growth slot and destination.
PATHS = [
    (0x3cd0480, 0x3f161e0, 0x388d4b0, 0x64e9008, 0x454a430, 0x457a650,
     0x64ead48, 0x455e560, 0x64e6510, 0x43bc210),
    (0x3cd29b0, 0x3f17320, 0x38930b0, 0x64e90a8, 0x45483d0, 0x456df50,
     0x64eac78, 0x4561b20, 0x64e65f0, 0x43bbdb0),
    (0x3cdf6b0, 0x3cdf6b0, 0x388cc70, 0x64e5860, 0x454ab30, 0x456da50,
     0x64e5f38, 0x455e1a0, 0x64e6620, 0x43bc590),
]
SLOTS = {0x64e4e18: ('driftsort_main', 0x36e3320), 0x64df6b8: ('panic_fmt', 0x1680e80)}
HELPERS = {0x3dd9f10: 'from_iter', 0x354faf0: 'bulk_push', 0x4376e80: 'insertion_sort_shift_left',
           0x3df8160: '5drift4sort', 0x3e1a630: '5drift4sort'}
for path, sort in zip(PATHS, [0x36e48d0, 0x36e7bb0, 0x3700af0], strict=True):
    _, _, _, slot, _, copy, dq_slot, grow, raw_slot, raw = path
    SLOTS.update({slot: ('driftsort_main', sort), dq_slot: ('4grow', grow),
                  raw_slot: ('8grow_one', raw)})
    HELPERS[copy] = 'wrap_copy'
for name, targets in [('from_iter', [0x3dd51f0, 0x3db2f90, 0x3daec70]),
                      ('bulk_push', [0x35600d0, 0x3566190, 0x35617f0]),
                      ('insertion_sort_shift_left', [0x43752e0, 0x436bd90, 0x4374530]),
                      ('drop_in_place', [0x38f37b0, 0x38f1c80])]:
    HELPERS.update(dict.fromkeys(targets, name))


def library(d, pie=False):
    deps = Path('target/release/deps')
    src = (d/'src/main.rs').read_text()
    require(src.count('fn main() {') == 1, 'model root')
    (d/'src/model.rs').write_text(src.replace('fn main() {', 'pub fn retain() {'))
    (d/'driver.rs').write_text('fn main() { node115_error_drop::retain(); }\n')
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Cllvm-args=-memssa-check-limit=40', '-L', 'dependency='+str(deps), '-L', 'dependency=.']
    imports = ['--extern', 'base=libbase.rlib', '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib']
    for dep in ['anyhow', 'bytes', 'rmp', 'rmp_serde', 'serde', 'serde_json', 'tikv_jemallocator']:
        lib, = (d/deps).glob('lib'+dep+'-*.rlib')
        imports += ['--extern', dep+'='+str(lib.relative_to(d))]
    subprocess.run([*flags, *imports, '--crate-name=node115_error_drop', '--crate-type=rlib',
                    '-Cembed-bitcode=yes', '-Ccodegen-units=16',
                    *(['-Crelocation-model=pie'] if pie else []), 'src/model.rs'], cwd=d, check=True)
    subprocess.run([*flags, '--extern', 'node115_error_drop=libnode115_error_drop.rlib',
                    '-Clto=thin', '-Ccodegen-units=16', '-Clink-arg=-Wl,--emit-relocs',
                    'driver.rs', '-o', 'driver'], cwd=d, check=True)
    return (d/'driver').read_bytes()


def inspect(node, data, reference, control, inline=False):
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    pc, = [a for a, (s, _) in p.symbols.items() if s == 'a368c5b0']
    require(p.symbols[pc][1] == p.frames[pc]['end']-pc == node.frames[TRACKER]['end']-TRACKER == 3529,
            'tracker extent')
    links, sites = {}, []
    parents = {t for path in PATHS for t in path[:2]}
    for f in reference['tracker']['relocations']:
        t, o = f['target_va'], f['offset']
        if t not in parents:
            continue
        x, y = node.read(TRACKER+o-1, 5), p.read(pc+o-1, 5)
        a = w.destination(y, pc+o-1, 1)
        require(x[0] == y[0] == 0xe8 and w.destination(x, TRACKER+o-1, 1) == t and
                p.symbols[a][0] == f['probe_reference'] and links.setdefault(t, a) == a, 'tracker call')
        add = w.pc_rela(text, syms, pc+o, a-pc-o-4, 4)
        sites.append(dict(target=t, probe=a, offset=o, node_call=x.hex(), probe_call=y.hex(), addend=add))
    require(len(sites) == 6 and set(links) == parents, 'tracker paths')
    rows, blob = {}, bytearray()

    def visit(t):
        if t not in rows:
            code, row = w.compare(node, p, text, syms, links, t)
            rows[t] = dict(row, offset=len(blob))
            blob.extend(code)
        return rows[t]['relocations']

    def got(t, slot, child):
        field, = [f for f in visit(t) if f['target_va'] == slot]
        require(field['node_function'] == child and links.setdefault(child, field['probe_function'])
                == field['probe_function'], 'slot destination')
        return field

    old_image = Image(control, False)
    old_text, old_syms = relocs(ELFFile(io.BytesIO(control)), 'text')
    controls = []
    gaps = {g['target']: g for g in reference['gaps']}

    def check_indirect(t, s):
        field = got(t, s, SLOTS[s][1])
        gap = gaps[t]
        old = bytes.fromhex(gap['source'])
        o = field['offset']
        require(len(old)+1 == rows[t]['comparison']['bytes'] and old[o-2] == 0xe8 and
                p.read(links[t]+o-2, 2) == b'\xff\x15', 'direct vs indirect')
        previous = gap['probe']
        require(old == old_image.read(previous, len(old)), 'control body')
        dest = w.destination(old, previous, o-1)
        w.pc_rela(old_text, old_syms, previous+o-1, dest-previous-o-3, 4)
        require(SLOTS[s][0] in old_image.symbols[dest][0], 'control destination')
        reject(w.compare, node, old_image, old_text, old_syms, {t: previous}, t)
        controls.append(dict(target=t, slot=s, offset=o, prior_dest=dest,
                             prior_call=old[o-2:o+3].hex(),
                             linked_call=p.read(links[t]+o-2, 6).hex()))

    # The quorum caller changes extent after its first call. Compare only the
    # incoming tracker call and the collector edge, never the enclosing body.
    q = w.QUORUM
    at = pc
    chain = []
    for parent, child, off in [(TRACKER, q, 0x844), (q, 0x451d640, 0xd2)]:
        x, y = node.read(parent+off-1, 5), p.read(at+off-1, 5)
        dest = w.destination(y, at+off-1, 1)
        require(x[0] == y[0] == 0xe8 and w.destination(x, parent+off-1, 1) == child and
                ('6quorum' if child == q else '9from_iter') in p.symbols[dest][0], 'collector edge')
        add = w.pc_rela(text, syms, at+off, dest-at-off-4, 4)
        chain.append(dict(target=child, probe=dest, offset=off, node_call=x.hex(), probe_call=y.hex(),
                          addend=add, node_size=node.frames[child]['end']-child, probe_size=p.symbols[dest][1]))
        at = dest
    links[0x451d640] = at
    check_indirect(0x451d640, 0x64e4e18)
    visit(0x4376e80)
    if not inline:
        visit(0x36e3320)
    for entry, insert, promote, slot, ring, copy, ds, grow, rs, raw in PATHS:
        for parent, child in [(entry, promote), (insert, ring)]:
            require(sum(f['target_va'] == child for f in visit(parent)) == 1, 'map child')
        for t, s in [(promote, slot), (ring, ds)]:
            check_indirect(t, s)
        require(sum(f['target_va'] == copy for f in visit(ring)) == 2, 'wrap branches')
        require([f['target_va'] for f in visit(copy)] == [0x64df568]*9, 'wrap moves')
        got(grow, rs, raw)
        require([f['target_va'] for f in visit(raw)] == [0x43bd550, 0x64df498], 'finish path')
    visit(0x43bd550)
    if not inline:
        visit(0x3700af0)
    for t in (0x43752e0, 0x436bd90, 0x4374530, 0x38f37b0, 0x38f1c80):
        visit(t)
    if inline:
        # The two narrow sort wrappers now fail the extent test. Follow
        # their slots, but keep the complete negative bodies separate.
        short = []
        for t in (0x36e3320, 0x3700af0):
            a = links[t]
            require(node.frames[t]['end'] == t+266 and p.frames[a]['end'] == a+258
                    and p.symbols[a][1] == 258, 'narrow wrapper')
            reject(w.compare, node, p, text, syms, links, t)
            short.append(policy.unmatched(node, p, text, t, a))

        extra = {0x36d80d0: 'drop_in_place', 0x36d59c0: 'drop_in_place',
                 0x3e18110: '5drift4sort', 0x3df07e0: '5drift4sort'}
        with patch.dict(w.HELPERS, extra):
            for t, err, drift, call, drop in [(0x36e48d0, 88, 0x3e18110, 178, 0x36d80d0),
                                              (0x36e7bb0, 96, 0x3df07e0, 187, 0x36d59c0)]:
                refs = visit(t)
                require(refs[0]['offset'] == err and refs[0]['target_va'] == 0x64df498
                        and any(f['offset'] == call and f['target_va'] == drift for f in refs)
                        and sum(f['target_va'] == drop for f in refs) == 1, 'wrapper branches')
                visit(drop)
            for t in (0x3da3970, 0x3d86810, 0x4590880, 0x3d8a730, 0x452dd80):
                visit(t)
            # The two NoVoter cleanups differ only in their displacement.
            # Bind both by their incoming calls before comparing the common arm.
            for parent, leaf in [(0x452dd80, 0x4536a60), (0x3d86810, 0x3d968f0)]:
                require((312, leaf) in [(f['offset'], f['target_va']) for f in visit(parent)], 'inner cleanup edge')
                require([(f['offset'], f['target_va']) for f in visit(leaf)]
                        == [(119, 0x3909ff0)], 'shared dying_next')
            require(links[0x4536a60] != links[0x3d968f0], 'folded cleanups')
            for parent, a, b in [(0x452dd80, 0x4536a60, 0x3d968f0),
                                 (0x3d86810, 0x3d968f0, 0x4536a60)]:
                reject(w.compare, node, p, text, syms, links | {a: links[b]}, parent)
            require((270, 0x4533ad0) in [(f['offset'], f['target_va']) for f in visit(0x4590880)], 'outer cleanup edge')
            require([f['offset'] for f in visit(0x4533ad0) if f['target_va'] == 0x452dd80]
                    == [46, 93], 'cleanup pair')
            for a, b, child in [(0x36d80d0, 0x38f37b0, 0x3da3970),
                                (0x36d59c0, 0x38f1c80, 0x3d86810)]:
                require(links[a] != links[b] and
                        all(any(f['target_va'] == child for f in visit(k)) for k in [a, b]),
                        'cleanup twins')
                caller = 0x36e48d0 if a == 0x36d80d0 else 0x36e7bb0
                reject(w.compare, node, p, text, syms, links | {a: links[b]}, caller)
        require(len(rows) == len({links[t] for t in rows}) == 40, 'inline extents')
        layouts = policy.groups(node, rows.values())
        require(len(layouts) == 35 and [0x3d968f0, 0x4536a60] in layouts
                and [0x36d80d0, 0x38f37b0] in layouts
                and [0x36d59c0, 0x38f1c80] in layouts, 'cleanup layouts')
        return dict(sites=sites, chain=chain, short=short, layouts=layouts,
                    records=[dict(r, source=p.read(links[t], r['comparison']['bytes']).hex())
                             for t, r in rows.items()])
    require(len(rows) == 30 and len(set(links[t] for t in rows)) == 30, 'unique extents')
    layouts = policy.groups(node, rows.values())
    require(len(layouts) == 28, 'twin groups')
    return bytes(blob), dict(target_sha256=v.SHA, tracker=TRACKER, probe_tracker=pc,
                              sites=sites, chain=chain, controls=controls, layouts=layouts, records=list(rows.values()))


def compare(node, data, reference, control):
    with patch.dict(w.SLOTS, SLOTS), patch.dict(w.HELPERS, HELPERS), \
            patch.dict(w.MESSAGES, {0x7d3dad: b'index out of bounds'}):
        return inspect(node, data, reference, control)


def pie_control(node, reference, data):
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    pc, = [a for a, (s, _) in p.symbols.items() if s == 'a368c5b0']
    require(p.symbols[pc][1] == 3529, 'PIE tracker extent')
    links = {TRACKER: pc}
    rows = []
    for rec in [reference['tracker'], *reference['records']]:
        t = rec['node']['start']
        if t != TRACKER and t not in (0x4351f60, w.QUORUM, 0x3dbacc0, 0x3cd0480, 0x3cd29b0,
                                     0x3f161e0, 0x3f17320, 0x3cdf6b0):
            continue
        a = links[t]
        if t == TRACKER:
            fields = rec['relocations']
            for f in fields:
                if f['kind'] != 4 or f['target_va'] == w.RESUME:
                    continue
                o = f['offset']
                b = w.destination(p.read(a, 3529), a, o)
                require(p.symbols[b][0] == f['probe_reference'], 'PIE direct symbol')
                w.pc_rela(text, syms, a+o, b-a-o-4, 4)
                require(links.setdefault(f['target_va'], b) == b, 'PIE repeated edge')
        else:
            code, row = w.compare(node, p, text, syms, links, t)
            rows.append(dict(row, source=code.hex()))
    controls = []
    for t in [0x451d640, *(path[j] for path in PATHS for j in [2, 4])]:
        a = links[t]
        length = p.symbols[a][1]
        require(a+length == p.frames[a]['end'] and length+1 == node.frames[t]['end']-t, 'PIE size')
        source = p.read(a, length)
        direct = []
        for k in sorted(k for k in text if a <= k < a+length and text[k][0] == 4):
            dest = w.destination(source, a, k-a)
            name = p.symbols.get(dest, ('', 0))[0]
            if name.endswith(('4grow', '14driftsort_main')):
                require(source[k-a-1] == 0xe8, 'PIE opcode')
                w.pc_rela(text, syms, k, dest-k-4, 4)
                direct.append(dict(offset=k-a, dest=dest, symbol=name))
        require(len(direct) == 1, 'PIE call')
        controls.append(dict(target=t, probe=a, source=source.hex(), call=direct[0]))
    require(len(rows) == 8, 'PIE parents')
    return dict(tracker=pc, parents=rows, controls=controls)


# Promotion, wrapper, direct displacement offset, drift, quicksort slot,
# quicksort, recursive median, scratch sort.
SORTS = [
    (0x451d640, 0x36e3320, 158, 0x3df8160, 0x64e98a0, 0x42e26a0, 0x4361b20, 0x43b34e0),
    (0x388d4b0, 0x36e48d0, 178, 0x3e18110, 0x64e9ad8, 0x426e410, 0x435e9e0, 0x43996f0),
    (0x38930b0, 0x36e7bb0, 187, 0x3df07e0, 0x64e9820, 0x42ed490, 0x4362340, 0x437eb40),
    (0x388cc70, 0x3700af0, 158, 0x3e1a630, 0x64e9b00, 0x42c87d0, 0x435bd60, 0x43775a0),
]
FOUR = 0x4366b40


def sorts(node, data, report):
    p = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    parents = {r['node']['start']: r for r in report['records']}
    links, sites, rows, blob = {}, [], [], bytearray()
    for r in parents.values():
        for f in r['relocations']:
            t, a = f['target_va'], f['probe_va']
            require(links.setdefault(t, a) == a, 'existing ring references')
    helpers = {FOUR: 'sort4_stable'}
    slots = {0x64dfb58: ('panic_on_ord_violation', 0x1686060)}
    messages = {0x7c95f1: b'mid > len'}

    def body(t):
        code, rec = w.compare(node, p, text, syms, links, t)
        rows.append(dict(rec, offset=len(blob)))
        blob.extend(code)
        return [f['target_va'] for f in rec['relocations']]

    for parent, wrapper, off, drift, slot, quick, pivot, small in SORTS:
        field, = [r for r in parents[parent]['relocations'] if r.get('node_function') == wrapper]
        a = field['probe_function']
        size = node.frames[wrapper]['end']-wrapper
        require(p.frames[a]['end'] == a+size and p.symbols[a][1] == size, 'wrapper extent')
        x, y = node.read(wrapper, size), p.read(a, size)
        require(x[off-1] == y[off-1] == 0xe8 and w.destination(x, wrapper, off) == drift, 'drift site')
        b = w.destination(y, a, off)
        helpers.update({drift: '5drift4sort', pivot: 'median3_rec', small: 'small_sort_general_with_scratch'})
        slots[slot] = ('quicksort', quick)
        with patch.dict(w.SLOTS, {**SLOTS, **slots}), patch.dict(w.HELPERS, helpers), \
                patch.dict(w.MESSAGES, messages):
            edge = w.bind(node, p, text, syms, links, a+off, drift, b)
            site = dict(wrapper=wrapper, probe=a, offset=off, edge=edge,
                        node_call=x[off-1:off+4].hex(), probe_call=y[off-1:off+4].hex())
            if wrapper in parents:
                require(parents[wrapper]['probe']['start'] == a and
                        dict(edge, offset=off) in parents[wrapper]['relocations'], 'matched wrapper')
            else:
                # Compare only the call. The first handle_error field moves.
                reject(w.compare, node, p, text, syms, {wrapper: a}, wrapper)
                first = min(pc-a for pc in text if a <= pc < a+size)
                orig = x.index(b'\xff\x15')+2
                require(orig != first and w.destination(x, wrapper, orig) == 0x64df498, 'target error call')
                error = w.destination(y, a, first)
                require(y[first-2:first] == b'\xff\x15', 'probe error call')
                w.bind(node, p, text, syms, links, a+first, 0x64df498, error)
                require((orig, first) == ((88, 91) if wrapper == 0x36e48d0 else (96, 99)),
                        'error call positions')
                site.update(node_error_offset=orig, probe_error_offset=first,
                            target_sha256=digest(x), source=y.hex())
            sites.append(site)
            require(body(drift).count(slot) == 4, 'drift branches')
            destinations = {f['probe_function'] for f in rows[-1]['relocations'] if f['target_va'] == slot}
            target, = destinations
            require(links.setdefault(quick, target) == target, 'quicksort slot')
            refs = body(quick)
            require(all(refs.count(v) == 1 for v in (slot, drift, pivot, small)), 'recursion')
            require(refs[-5:] == [0x7c95f1, 0x64840d0, 0x64df6b8, 0x64840e8, 0x64df570],
                    'quicksort checks')
            require(body(pivot).count(pivot) == 3, 'median recursion')
            require(body(small).count(FOUR) == (2 if small == 0x43996f0 else 0), 'four-element runs')
            if small == 0x43996f0:
                require(body(FOUR) == [0x64dfb50]*4, 'four comparisons')
    layouts = policy.groups(node, rows)
    require(len(rows) == len({r['probe']['start'] for r in rows}) == 17 and
            len(layouts) == 13, 'distinct sorts')
    # Binding one equal-layout specialization to the other must fail.
    for left, right in zip(SORTS[0][3:], SORTS[3][3:], strict=True):
        if left in slots:
            continue
        require(sorted([left, right]) in layouts and links[left] != links[right], 'sort twins')
        # Self-recursive pivots and scratch sorts can be indistinguishable
        # in isolation. Force a swapped binding at the caller.
        caller = {0x3df8160: 0x36e3320, 0x42e26a0: 0x3df8160,
                  0x4361b20: 0x42e26a0, 0x43b34e0: 0x42e26a0}[left]
        with patch.dict(w.SLOTS, {**SLOTS, **slots}), patch.dict(w.HELPERS, helpers), \
                patch.dict(w.MESSAGES, messages):
            if caller == 0x36e3320:
                links[caller] = parents[caller]['probe']['start']
            if left == 0x42e26a0:
                # The caller addresses the quicksort slot.
                left, right = SORTS[0][4], SORTS[3][4]
            w.compare(node, p, text, syms, links, caller)
            reject(w.compare, node, p, text, syms, links | {left: links[right]}, caller)
    return bytes(blob), sites, rows


def extend(node, data, body, report):
    extra, sites, rows = sorts(node, data, report)
    report['sort_sites'] = sites
    report['records'].extend(dict(r, offset=len(body)+r['offset']) for r in rows)
    report['layouts'] = policy.groups(node, report['records'])
    require(len(report['layouts']) == 41 and
            len({r['probe']['start'] for r in report['records']}) == 47, 'combined layouts')
    return body + extra, report


def wrappers(node, data, reference, control):
    with patch.dict(w.SLOTS, SLOTS), patch.dict(w.HELPERS, HELPERS), \
            patch.dict(w.MESSAGES, {0x7d3dad: b'index out of bounds'}):
        return inspect(node, data, reference, control, inline=True)


def run(node, d):
    before, local, control = policy.build(d)
    body, reference = policy.examine(node, before, local, control)
    require(body == (HERE/'policy.bin').read_bytes() and
            json.dumps(reference, indent=1)+'\n' == (HERE/'policy.json').read_text(), 'policy baseline')
    data = library(d)
    body, report = extend(node, data, *compare(node, data, reference, control))
    report['pie'] = pie_control(node, reference, library(d, pie=True))
    base = d/'base.rs'
    src = base.read_text()
    start = '    fn next(&mut'
    require(src.count(start) == 1, 'iterator method')
    base.write_text(src.replace(start, '    #[inline]\n'+start))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib', '--crate-name=base',
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Cembed-bitcode=yes', 'base.rs'],
                   cwd=d, check=True)
    report['inline'] = wrappers(node, library(d), reference, control)
    return body, report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(raw) == v.SHA, 'node digest')
    node = Image(raw, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        first, second = [run(node, Path(directory)/key) for key in ('a', 'b')]
    require(first == second, 'build drift')
    body, report = first
    for suffix, data in [('bin', body), ('json', (json.dumps(report, indent=1)+'\n').encode())]:
        path = HERE/('ring.'+suffix)
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, 'comparison drift')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    print('Two clean builds. Seven direct calls in both the binary and PIE library controls.')
    current = report['inline']
    label = 'inline'
    keys = {min(g) for g in current['layouts']}
    group = [r['comparison'] for r in current['records'] if r['node']['start'] in keys]
    print(label, len(current['records']), 'extents,', len(group), 'layouts,',
          sum(c['raw_equal'] for c in group), 'raw equal,',
          sum(c['raw_equal_bytes'] for c in group), '/', sum(c['bytes'] for c in group),
          'raw bytes,', sum(c['non_relocation_bytes'] for c in group), 'equal outside',
          sum(c['relocation_bytes'] for c in group)//4, 'RELA fields')
    for label, keys in [('all', {r['node']['start'] for r in report['records']}),
                        ('layouts', {min(g) for g in report['layouts']}),
                        ('sort layouts', {min(g) for g in report['layouts'][28:]}),
                        ('previously short', {r['target'] for r in report['controls']})]:
        group = [r['comparison'] for r in report['records'] if r['node']['start'] in keys]
        print(label, len(group), 'FDEs,', sum(c['raw_equal'] for c in group), 'raw equal,',
              sum(c['raw_equal_bytes'] for c in group), '/', sum(c['bytes'] for c in group),
              'raw bytes,', sum(c['non_relocation_bytes'] for c in group), 'equal outside',
              sum(c['relocation_bytes'] for c in group)//4, 'RELA fields')


if __name__ == '__main__':
    main()
