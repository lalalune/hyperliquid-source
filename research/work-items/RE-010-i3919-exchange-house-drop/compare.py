"""Follow the #115 Locus element drop through the compiled Rust symbol graph."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-bin-visitors')
from check import SHA, census, require, sha, unwind

sys.path.insert(0, "tools")
from clearinghouse_fields_115 import bind

HERE = Path(__file__).resolve().parent
ROOT = 0x230f810
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = {FREE: (0x635de30, '_rjem_sdallocx'), PANIC: (0x1680cab, 'panic_in_cleanup')}
# Observed transfer destinations in relocation order, including landing pads.
TARGETS = {
    ROOT: [FREE, FREE, 0x2471e20, 0x24fb0a0, FREE, FREE, 0x230e0c0, 0x230d930,
           FREE, 0x2470e10, 0x2444c50, FREE, 0x24465c0, FREE, 0x24465c0, FREE,
           0x24465c0, 0x2308660, FREE, FREE, 0x230e0c0, 0x230d930, 0x22fcce0,
           0x2476150, 0x23122b0, 0x23122b0, 0x23122b0, 0x2308660, RESUME, PANIC],
    0x2471e20: [0x244d810, FREE, 0x247d140, 0x244d810, 0x2434f20, RESUME, PANIC],
    0x2434f20: [0x244d810, FREE, 0x247d140, 0x244d810],
    0x24fb0a0: [FREE, 0x247d140, FREE, 0x247d140, 0x24aba90, PANIC, 0x24aba90,
                0x24b2130, RESUME, PANIC, PANIC],
    0x24aba90: [FREE, 0x247d140, FREE],
    0x24b2130: [FREE, 0x247d140, 0x24aba90, RESUME, PANIC],
    0x22fcce0: [0x2470e10, FREE],
    0x2476150: [0x2444c50],
    0x23122b0: [FREE, 0x24465c0],
}
GAPS = {0x230e0c0: 'Users', 0x230d930: 'Oracle', 0x2308660: 'Mode',
        0x2444c50: 'dying_next', 0x24465c0: 'dying_next', 0x244d810: 'dying_next',
        0x2470e10: 'BTreeMap', 0x247d140: 'BTreeMap'}


def callers(t):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, end, sites in [(0x183c570, 0x183c857, [0x183c7bb, 0x183c828]),
                              (0x18a5920, 0x18a59e2, [0x18a5950, 0x18a59b0]),
                              (0x2680850, 0x2680aed, [0x2680a20, 0x2680a9f]),
                              (0x26866a0, 0x26869cd, [0x2686904, 0x268698f])]:
        require(t.fde[start] == end, 'caller FDE')
        code = list(decoder.disasm_lite(t.read(start, end-start), start))
        calls = [pc for pc, _, op, arg in code if op == 'call' and arg == hex(ROOT)]
        require(calls == sites and code[-1][0]+code[-1][1] == end, 'call sites')
        if start == 0x2680850:
            require((0x268090e, 5, 'call', '0x1beb080') in code, 'element decoder')
        for site in sites:
            require(any(0 < site-pc <= 14 and op == 'lea' and '0x510]' in arg
                        for pc, _, op, arg in code), 'row stride')


def functions(tree, limit):
    out = {}
    paths = sorted((tree/str(limit)).glob('lib.probe.*.rcgu.o'))
    require(len(paths) == 5, 'codegen units')
    for path in paths:
        obj = census.Obj(path)
        for fn in obj.funcs:
            out.setdefault(fn[0], []).append((path, obj, fn))
    name, = [key for key in out if 'drop_in_place$LT$probe..House$GT$' in key]
    return out, name


def replay(tree, t, im, label=65):
    units, name = functions(tree, label)
    names = {ROOT: name}
    frames, matched, gaps = {}, [], []
    for pc, sites in TARGETS.items():
        (path, obj, f), = units[names[pc]]
        key, raw, fields, sec, pos = f
        end = t.fde[pc]
        require(end == im.fdes[pc]['end'] == pc+len(raw), 'bounds')
        if path not in frames:
            frames[path] = unwind.Object(path.read_bytes())
        frame = frames[path].frame(sec, pos)
        require(unwind.cause(frame, im.frame(pc)) == 'equal', 'unwind')
        target = t.read(pc, end-pc)
        masks = census.rows_for(f)
        score = census.byte_progress.compare(raw, target, masks)
        require(score['relocation_qualified'], 'fixed bytes')
        placed = bytearray(raw)
        for (x, kind, sym, add), dest in zip(fields, sites, strict=True):
            label = (sym.name or obj.sections[sym['st_shndx']].name).removeprefix('.text.')
            require(add == -4 and raw[x:x+4] == bytes(4), 'RELA')
            require(names.setdefault(dest, label) == label, 'shared symbol')
            if dest in GOT:
                addr, part = GOT[dest]
                require(kind == 9 and t.rel[dest] == addr and part in label, 'GOT')
            else:
                require(kind == 4 and raw[x-1] in (0xe8, 0xe9), 'transfer')
                if dest == RESUME:
                    require(label == '_Unwind_Resume', 'resume')
                else:
                    (other, _, callee), = units[label]
                    if other == path:
                        require(obj.referent(sym, 0)[:2] == callee[3:5], 'local definition')
                    else:
                        require(sym['st_shndx'] == 'SHN_UNDEF', 'cross-object reference')
            delta = dest-pc-x-4
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != target[x:x+4], 'shift')
        require(placed == target and placed != t.read(pc+1, len(raw)), 'placement')
        for i in range(len(raw)):
            placed[i] ^= 1
            require(placed != target, 'mutation')
            placed[i] ^= 1
        matched.append(dict(start=pc, end=end, compiled=key, body_sha256=sha(raw),
                            target_body_sha256=sha(target), raw_equal_bytes=score['raw_equal_bytes'],
                            relocations=masks, destinations=sites, fde=im.fdes[pc]['fde'],
                            cie=frame['cie'].hex(), cfa=frame['cfa'].hex(), personality=frame['personality'],
                            lsda=(frame['lsda'] or b'').hex(), sites=frame['sites']))
    require(set(names) == set(TARGETS) | set(GOT) | set(GAPS) | {RESUME}, 'edge coverage')
    for pc, part in GAPS.items():
        (_, _, fn), = units[names[pc]]
        require(part in fn[0], 'outer callee')
        size = t.fde[pc]-pc
        diff = None
        if len(fn[1]) == size:
            score = census.byte_progress.compare(fn[1], t.read(pc, size), census.rows_for(fn))
            diff = score['non_relocation_difference_offsets']
            require(bool(diff), 'unexpected helper match')
        gaps.append([pc, len(fn[1]), size, sha(fn[1]), diff])
    (_, _, root), = units[name]
    body = root[1]
    skip = {x+i for x, *_ in root[2] for i in range(4)}
    peers = sorted((sum(x != y and i not in skip for i, (x, y) in enumerate(zip(body, t.read(a, len(body))))), a)
                   for a in t.bylen[len(body)])
    require(peers[0] == (0, ROOT) and peers[1][0] > 0, 'sibling')
    controls = []
    for limit, size in [(100, 1078), (25, 653)]:
        alts, key = functions(tree, limit)
        (_, _, fn), = alts[key]
        require(len(fn[1]) == size != len(body), 'import control')
        controls.append([limit, size, sha(fn[1])])
    row, *helpers = matched
    row.update(offset=0, component='risk', dependency=None,
               symbol='Clearinghouses element drop, stride 0x510, layout reconstruction')
    return dict(target_sha256=SHA, windows=[row], crate='probe', windows_total=1,
                bytes_total=len(body), raw_equal_bytes=row['raw_equal_bytes'], helpers=helpers,
                symbols=names, gaps=gaps, peers=len(peers), closest=peers[:3], controls=controls), body


def inspect(tree, t, image):
    doc, raw = replay(tree, t, image)
    alt, control = replay(tree, t, image, 'alternative')
    require(control == raw, 'parent ambiguity')
    require([r['body_sha256'] for r in alt['helpers']] ==
            [r['body_sha256'] for r in doc['helpers']], 'helper ambiguity')
    require(alt['symbols'] != doc['symbols'] and alt['gaps'] != doc['gaps'], 'different callees')
    doc['alternative'] = {k: alt[k] for k in ['symbols', 'gaps']}
    return doc, raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.dirs[0].resolve() != args.dirs[1].resolve(), 'distinct builds')
    image, t = unwind.load_target(), census.Target()
    require(sha(image.data) == sha(t.raw) == SHA, 'digest')
    callers(t)
    fields = bind(t.raw)
    require(fields['sha256'] == SHA, 'serializer digest')
    for group, indices, offsets in [
        ('clearinghouse', [0, 1, 2, 8, 9, 10, 15, 16, 17],
         [0, 0x60, 0x148, 0x2f8, 0x4c8, 0x318, 0x338, 0x358, 0x378]),
        ('perp_meta', [0, 2, 4], [0, 0x30, 0x18]),
    ]:
        for i, offset in zip(indices, offsets, strict=True):
            field = fields[group]['fields'][i]
            require(int(field['offset'], 16) == offset, 'field offset')
    doc, raw = inspect(args.dirs[0], t, image)
    require((doc, raw) == inspect(args.dirs[1], t, image), 'two builds')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    for group in ('clearinghouse', 'perp_meta'):
        print(group, [(r['offset'], r['name']) for r in fields[group]['fields']])
    for w in doc['windows']+doc['helpers']:
        print(hex(w['start']), hex(w['end']), w['raw_equal_bytes'], 'raw', len(w['relocations']),
              'sites, placed and unwind equal, LSDA bytes', len(w['lsda'])//2)
    for a, n, m, _, diff in doc['gaps']:
        print('gap', hex(a), n, 'vs', m, 'fixed differences', len(diff) if diff else 'extent')
    for a, n, m, _, diff in doc['alternative']['gaps']:
        print('alternative', hex(a), n, 'vs', m, 'fixed differences', len(diff) if diff else 'extent')
    print('peers', doc['peers'], 'nearest', [(n, hex(a)) for n, a in doc['closest']])
    print('controls', doc['controls'])
    for file, data in [('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', raw)]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
