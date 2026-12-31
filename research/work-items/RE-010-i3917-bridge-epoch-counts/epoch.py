"""RE-010 #3917. Linked epoch counters and their membership tests in #115."""
import argparse
import io
import json
from pathlib import Path
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3917-bridge-linked-decisions'))
# The imported linked packet uses the earlier finalized-count rebuild module.
from linked import (ROOT, Image, build, calls, compare_frames, destination, digest,
                    pc_rela, reject, relocs, require, v, validate)
from replay import checked
from paths import walk
from check_rows import tests

CASES = [(0x368b9d0, 0x368c01e, 0x4352850, 0x4552770, 0x35bd570),
         (0x368e2e0, 0x368e91f, 0x4353290, 0x45521d0, 0x35bd940)]
LEFT = [214, 580, 615, 724, 767, 866, 872, 879, 885]
RIGHT = [182, 468, 567, 676, 719, 857, 863, 870, 876]


def frame(image, pc, size):
    row = image.extract(pc, size, [])
    require(row['lsda'] is None, 'unexpected LSDA')
    checked(row, 'frame', bytes.fromhex(row['frame']))
    return row


def counter_cfi(left, right):
    # The deallocation point moves with the epilogue. DW_CFA_advance_loc2
    # follows seven compact advances to PC+0x11 (the end of SUB RSP).
    require(left['common'] == right['common'], 'CIE mismatch')
    x, y = [checked(r, 'frame', bytes.fromhex(r['frame'])) for r in (left, right)]
    require(len(x) == len(y) == 80 and x[16:51] == y[16:51] and x[54:] == y[54:],
            'frame program')
    for data, size, end in [(x, 889, 0x354), (y, 880, 0x34b)]:
        require(int.from_bytes(data[12:16], 'little') == size and data[51] == 3
                and 17 + int.from_bytes(data[52:54], 'little') == end, 'epilogue advance')


def search(node, probe, t, a, text, syms):
    name, size = probe.symbols[a]
    ring = t in (0x4552770, 0x45521d0)
    require(name.endswith('binary_search_by' if ring else 'search_tree'), 'search kind')
    x, y = node.read(t, size), probe.read(a, size)
    left, right = frame(node, t, size), frame(probe, a, size)
    compare_frames(left, right)
    rows = []
    for off in sorted(k-a for k in text if a <= k < a+size):
        k, add, idx = text[a+off]
        slot = destination(y, a, off)
        sym = syms.get_symbol(idx).name
        require((k, add, sym, probe.dynamic[slot], node.dynamic[0x64dfb50]) ==
                (9, -4, 'memcmp', 'memcmp', 'memcmp'), 'comparison import')
        rows.append(dict(offset=off, width=4, type=k, addend=add, symbol=sym,
                         target_va=0x64dfb50, probe_va=slot))
    result = validate(y, x, a, t, rows)
    for j in range(size):
        bad = bytearray(y)
        bad[j] ^= 1
        reject(validate, bad, x, a, t, rows)
    for j in range(len(rows)):
        reject(validate, y, x, a, t, rows[:j]+rows[j+1:])
    reject(validate, y[:-1], x, a, t, rows)
    return dict(node=left, probe=right, symbol=name, fields=rows, comparison=result,
                target_sha256=digest(x), source=y.hex())


def bindings(node, probe, t, a, destinations, text, syms):
    x, y = node.read(t, 889), probe.read(a, 880)
    require(sorted(k-a for k in text if a <= k < a+880) == RIGHT, 'field offsets')
    rows, searches = [], []
    for i, (l, r, target) in enumerate(zip(LEFT, RIGHT, destinations, strict=True)):
        k, add, idx = text[a+r]
        sym = syms.get_symbol(idx)
        addr = destination(y, a, r)
        require(destination(x, t, l) == target, 'target binding')
        row = dict(node_offset=l, probe_offset=r, target=target, probe=addr,
                   type=k, addend=add, symbol=sym.name, width=4)
        if i < 5:
            require((k, add, sym['st_value']) == (4, -4, addr)
                    and x[l-1] == y[r-1] == 0xe8, 'direct call')
            if i in (0, 1, 3):
                require(probe.symbols[addr] == ('_ZN4base9tree_next', 5), 'adapter')
                jump = probe.read(addr, 5)
                step = destination(jump, addr, 1)
                require(jump[0] == 0xe9 and 'btree..map..Iter' in probe.symbols[step][0], 'tree step')
                pc_rela(text, syms, addr+1, step-addr-5, 4)
                row.update(adapter=jump.hex(), step=step, node_size=node.frames[target]['end']-target,
                           step_size=probe.symbols[step][1])
            else:
                searches.append(search(node, probe, target, addr, text, syms))
        elif i in (5, 7):
            pc_rela(text, syms, a+r, addr-a-r-4, 2)
            location = v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 2, addr)
            require(location == v.meaning(node.data, node.sections, node.dynamic, None, 2, target),
                    'overflow location')
            row.update(location=location)
        else:
            kind, fn = ('add', 0x1681da0) if i == 6 else ('sub', 0x1681e40)
            require((k, add) == (9, -4) and int(probe.dynamic[addr], 16) == sym['st_value']
                    and node.dynamic[target] == hex(fn) and fn in node.frames
                    and 'panic_const_'+kind+'_overflow' in sym.name, 'panic GOT')
            row.update(node_function=fn)
        rows.append(row)
    require(rows[1]['probe'] == rows[3]['probe'], 'two different inner iterators')
    return rows, searches


def examine(node, data):
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    cases = []
    for caller, site, t, ring, tree in CASES:
        c, = [a for a, (s, _) in probe.symbols.items() if s == f'a{caller:x}']
        require(calls(node, caller, t) == [site], 'incoming call')
        q = c+site-caller
        a = destination(probe.read(q, 5), q, 1)
        require(probe.symbols[a] == ('_ZN4base6SatSum7sat_sum', 880)
                and calls(probe, c, a) == [q], 'compiled counter')
        pc_rela(text, syms, q+1, a-q-5, 4)
        guard = node.read(site+5, 12)
        require(guard == probe.read(q+5, 12) and guard[:8] == bytes.fromhex('483d970800000f87'),
                'unsigned limit')
        left, right = frame(node, t, 889), frame(probe, a, 880)
        counter_cfi(left, right)
        altered = bytearray.fromhex(right['frame'])
        altered[52] ^= 1
        reject(counter_cfi, left, dict(right, frame=altered.hex()))
        destinations = [0x37ca060, 0x37c7030, ring, 0x37c7030, tree,
                        0x6487748, 0x64df520, 0x6487a00, 0x64df848]
        refs, helpers = bindings(node, probe, t, a, destinations, text, syms)
        x, y = node.read(t, 889), probe.read(a, 880)
        paths = walk(x, y, LEFT, RIGHT)
        reject(walk, x, y[:-1], LEFT, RIGHT)
        reject(walk, x, y, LEFT, RIGHT[:-1])
        for i in range(9):
            bad_refs = destinations.copy()
            bad_refs[i] += 1
            reject(bindings, node, probe, t, a, bad_refs, text, syms)
        # Status offset, inner stride, saturation, closed exit and overflow edges.
        for off in (0xf5, 0x202, 0x6c, 0x235, 0x333):
            bad = bytearray(x)
            bad[off] ^= 1
            reject(walk, bad, y, LEFT, RIGHT)
        for off in (0x1c4, 0x303, 0x305, 0x31b, 0x1f8):
            bad = bytearray(y)
            bad[off] ^= 1
            reject(walk, x, bad, LEFT, RIGHT)
        cases.append(dict(caller=caller, site=site, probe_caller=c, probe_site=q, guard=guard.hex(),
                          node=left, probe=right, node_body=x.hex(), probe_body=y.hex(),
                          node_sha256=digest(x), probe_sha256=digest(y), fields=refs,
                          correspondence=paths, searches=helpers))
    for key, offsets in [('node_body', LEFT), ('probe_body', RIGHT)]:
        u, w = [bytes.fromhex(row[key]) for row in cases]
        require(all(i in {o+j for o in offsets for j in range(4)}
                    for i, (l, r) in enumerate(zip(u, w, strict=True)) if l != r), 'twin layout')
    require(cases[0]['correspondence'] == cases[1]['correspondence'], 'graph drift')
    return dict(target_sha256=v.SHA, counters=cases)


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--write', action='store_true')
    write = args.parse_args().write
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'node digest')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        result = examine(node, build(Path(d)/'first'))
        tests(Path(d)/'first')
        require(result == examine(node, build(Path(d)/'second')), 'build drift')
    doc = HERE/'comparison.json'
    raw = json.dumps(result, indent=1, sort_keys=True)+'\n'
    if write:
        doc.write_text(raw)
    require(doc.read_text() == raw, 'comparison drift')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    for row in result['counters']:
        print(hex(row['node']['start']), '889 target / 880 probe, unmatched,',
              len(row['correspondence']['pairs']), 'paired instruction states')
        for h in row['searches']:
            r = h['comparison']
            print(hex(h['node']['start']), r['raw_equal_bytes'], 'raw equal of',
                  len(h['source'])//2, 'bytes,', len(h['fields']), 'fields, zero other differences')
    print('Two identical comparisons. Counter path mutations and all search flips rejected.')


if __name__ == '__main__':
    main()
