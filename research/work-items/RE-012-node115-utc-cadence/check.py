"""RE-012. Compare the #115 transport UTC gate and all three of its callees."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-012-node115-ip-admission'
sys.path.insert(0, str(PRIOR))
from replay import (Object, SHA256, compare, displacement, load_image, read, replay,
                    require, select, sha, stable)

TICK, ACQUIRE = 0x154ce40, 0x47849c0
CONVERT, ROLLOVER, DATE = 0x15ed960, 0x162a9a0, 0x16290d0
CALENDAR_END = 0x4679d0
CALLS = [
    (0x4784aa8, 0x64e0008, TICK),
    (0x57d32cf, 0x64e0008, TICK),
    (0x47718cf, 0x64e0008, TICK),
    (0x154ce88, 0x64e0f70, CONVERT),
    (0x154cee3, 0x64e0f78, ROLLOVER),
    (0x154cf4f, 0x64e0aa0, DATE),
]
HELPERS = [
    (CONVERT, 'node115_base', '21duration_from_seconds'),
    (ROLLOVER, 'chrono', '22overflowing_add_signed'),
    (DATE, 'chrono', '8add_days'),
]
OPERANDS = {
    CONVERT: [0x4599a0, 0x64e1890, 0x459090, 0x459090, 0x459360, 0x458d58],
    ROLLOVER: [0x6405848, 0x64df520, 0x6405860, 0x64df520, 0x64058a8, 0x64df848,
               0x6405890, 0x64df848, 0x6405878, 0x64df520, 0x6405830, 0x64df520],
    DATE: [0x46bcaa, 0x46be3b, 0x6405408, 0x64df848, 0x64053c0, 0x64df848,
           0x6405420, 0x64df620, 0x64053d8, 0x64df620, 0x64053f0, 0x64df520],
}
TARGETS = {
    0x64e1890: ('round', 0x63efe40),
    0x64df520: ('panic_const_add_overflow', 0x1681da0),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40),
    0x64df620: ('panic_bounds_check', 0x1680cbf),
}


def check(directory, earlier):
    # Re-use all acquisition, constructor and cleanup controls first.
    report, raw = replay(directory)
    im = load_image()
    rel = im.relative()
    out = dict(target_sha256=SHA256, calls=[], fields=[], records=[])
    mutations = 0

    def fixed(pc, expected):
        nonlocal mutations
        if isinstance(expected, str):
            expected = bytes.fromhex(expected)
        body = read(im, pc, len(expected))
        require(body == expected, f'field {pc:#x}')
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            require(bad != expected, 'mutated field')
        mutations += len(body)
        out['fields'].append(dict(address=pc, data=body.hex()))

    for pc, slot, dest in CALLS:
        fixed(pc, b'\xff\x15'+struct.pack('<i', slot-pc-6))
        require(rel[slot] == dest, 'callee')
        out['calls'].append(dict(pc=pc, caller=im.fde(pc), slot=slot, target=im.exact_fde(dest)))
    require(im.exact_fde(TICK) == (TICK, 0x154cfe0), 'cadence extent')
    fixed(0x154ce54, '8b6f0885ed0f845f010000')
    fixed(0x154ce8e, '89d6b900ca9a3b48f7e14889c189f04801c14883d200')
    fixed(0x154cea4, '48b8ffffffffffffff7f4839c1480f43c84885d2480f45c8')
    fixed(0x154cf08, '7674')
    fixed(0x154cf24, '7258')
    fixed(0x154cf55, '85c07425')
    fixed(0x154cf74, '45392f0f9cc27427eb3c')
    for pc, op, offset in [(0x154cf86, '4c8d3d', 0), (0x154cf8d, '488d05', 8), (0x154cf94, '488d0d', 4)]:
        fixed(pc, bytes.fromhex(op)+struct.pack('<i', CALENDAR_END+offset-pc-7))
    fixed(CALENDAR_END, struct.pack('<iII', 0x7fffd6de, 86399, 999_999_999))
    fixed(0x154cf9b, '45392f0f9cc275178b54240c39110f92c2750c8b4c24083908720831c0eb1784d274f8')
    fixed(0x154cfbe, '4883c308418b4608894308498b06488903b001')

    old = json.loads((PRIOR/'records.json').read_text(encoding="utf-8"))
    chunks = raw.splitlines()
    delta = []
    for r, prev, chunk in zip(report['records'], old['records'], chunks, strict=True):
        require(r['start'] == prev['start'] and r['target_body_sha256'] == prev['target_body_sha256'],
                'native input changed')
        if r['source_body_sha256'] != prev['source_body_sha256']:
            delta.append((hex(r['start']), prev['source_size'], r['source_size']))
            require(r['start'] in ([ACQUIRE] if earlier else [ACQUIRE, TICK]), 'unrelated body changed')
        require(r['comparison'] == prev['comparison'] and r.get('bindings') == prev.get('bindings'),
                'prior comparison or binding')
    print('Changes from the original admission object', delta)
    if earlier:
        return None, None

    deps = directory / 'release/deps'
    root, = (p.name for p in deps.glob('ip_admission-????????????????')
             if p.samefile(deps.parent/'ip-admission'))
    bodies = []

    def record(start, name, code):
        _, end = im.exact_fde(start)
        target = read(im, start, end-start)
        row = dict(start=start, end=end, target=target.hex(), target_body_sha256=sha(target),
                   symbol=stable(name), source_offset=sum(map(len, bodies)), source_size=len(code),
                   source_body_sha256=sha(code), comparison=None)
        out['records'].append(row)
        bodies.append(code)
        return row, target

    for pc in [TICK, ACQUIRE]:
        originals = [Object(f) for f in sorted(deps.glob(root+'.ip_admission.*.o'))]
        obj, name, sec, code = select(originals, '7Cadence4tick' if pc == TICK else '5PerIp13timed_acquire', pc)
        row, target = record(pc, name, code)
        row['object_references'] = [dict(offset=o, kind=k, addend=a, symbol=stable(s[0]))
                                     for o, k, a, s in obj.rela(sec)]
        require(len(target) != len(code), 'review for alignment')
        if pc == TICK:
            for (_, _, fragment), ref in zip(HELPERS, row['object_references'], strict=True):
                at = ref['offset']
                require(fragment in ref['symbol'] and (ref['kind'], ref['addend']) == (9, -4)
                        and code[at-2:at] == b'\xff\x15', 'rebuilt gate call')

    for pc, crate, symbol in HELPERS:
        group = [Object(f) for f in sorted(deps.glob(root+'.'+crate+'-*.o'))]
        obj, name, sec, code = select(group, symbol, pc)
        row, target = record(pc, name, code)
        masks, bindings = [], []
        for ref, dest in zip(obj.rela(sec), OPERANDS[pc], strict=True):
            at, kind, add, (sym, section, val, size, _) = ref
            require(displacement(pc, target, at) == dest and add == -4, 'operand')
            masks.append(dict(offset=at, kind=kind, addend=add))
            binding = dict(offset=at, operand=dest, symbol=stable(sym))
            if kind == 9:
                tag, entry = TARGETS[dest]
                require(tag in sym and rel[dest] == entry, 'helper')
                binding['entry'] = entry
            else:
                require(kind == 2, 'unexpected reference')
                data = obj.data[section]
                if pc == CONVERT:
                    fixed(dest, data[val:val+8])
                elif dest in (0x46bcaa, 0x46be3b):
                    require(size == (401 if dest == 0x46bcaa else 400), 'calendar table size')
                    fixed(dest, data[val:val+size])
                else:
                    path, line, col = im.location(dest, rel)
                    suffix = path.split('/chrono/')[-1]
                    length, line_obj, col_obj = struct.unpack_from('<QII', data, val+8)
                    (pos, tag, extra, (_, path_sec, start, _, _)), = obj.rela(section)
                    at_path = start+extra
                    src = obj.data[path_sec][at_path:at_path+length]
                    require((pos, tag) == (val, 1) and suffix.startswith('src/naive/') and
                            src.endswith(('/'+suffix).encode()) and (line, col) == (line_obj, col_obj),
                            'Chrono location')
                    fixed(dest+8, struct.pack('<QII', len(path), line, col))
                    binding['location_suffix'] = [suffix, line, col]
            bindings.append(binding)
        metrics = compare(code, target, masks)
        require(metrics['relocation_qualified'], 'helper mismatch')
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            covered = next((b for b in bindings if b['offset'] <= i < b['offset']+4), None)
            if covered:
                require(displacement(pc, bad, covered['offset']) != covered['operand'], 'redirected operand')
            else:
                require(not compare(code, bad, masks)['relocation_qualified'], 'instruction change')
        mutations += len(target)
        row.update(comparison=metrics, relocations=masks, bindings=bindings)
    out['mutations'] = mutations
    return out, ''.join(b.hex()+'\n' for b in bodies)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--earlier', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = check(args.directory, args.earlier)
    if args.earlier:
        print(SHA256, 'earlier gate, including the original 742-byte mismatch, reproduced')
        sys.exit()
    for filename, data in [('records.json', json.dumps(report, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/filename).write_text(data, encoding="utf-8")
        else:
            require((HERE/filename).read_text(encoding="utf-8") == data, filename+' differs')
    print(SHA256, len(report['calls']), 'calls,', report['mutations'], 'byte mutations')
    for r in report['records']:
        m = r['comparison']
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              (m['raw_equal_bytes'], m['non_relocation_difference_offsets']) if m else 'extent mismatch')
