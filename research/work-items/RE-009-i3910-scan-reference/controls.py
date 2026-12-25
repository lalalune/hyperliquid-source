"""RE-009 #3910. Exercise independently linked counterexamples for the same five roots."""
from pathlib import Path
import argparse
import json
import struct
import sys

sys.dont_write_bytecode = True
from replay import (ARCHIVE, EVM, GROUPS, HERE, SLOT, base, baseline, linked_field, mask,
                    portable, refs, require, sha, verify)

# All seven parser alternatives are retained by the Rust archive scan harness.
VARIANTS = ('scan', 'scan_keep', 'scan_chunks', 'scan_read', 'scan_transposed',
            'scan_default', 'scan_fixed', 'scan_flat')


def differing(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def changed_helper(target, case, library, bases, child, expected):
    # Same caller can hide a different reference. Require the audit to see it.
    rows = refs.windows(case, target, bases, library)
    require(sorted(int(r['start'], 16) for r in rows) == sorted(bases), 'control missing caller')
    image = base.Link(case / 'probe')
    records = {}
    for r in rows:
        del r['body']
        verify.check(target, r)
        f, = [x for x in r['fields'] if x['class'] not in refs.SAME + ('cell',)]
        require(f['class'] == 'other' and f['to'] == hex(child), 'control did not isolate the reference')
        info = linked_field(image, image.caller(r), f, target)
        raw = bytes.fromhex(info['rejected_code'])
        length = target.elf.fdes[child]['end'] - child
        rels = f['compiled']['fields']
        require(len(raw) == expected, 'unexpected control size')
        detail = {'offset': hex(f['offset']), 'target': f['to'], 'size': expected,
                  'target_size': length, 'masked_sha256': sha(mask(raw, rels)), 'fields': rels}
        if expected == length:
            diff = differing(mask(raw, rels), mask(target.read(child, length), rels))
            require(diff == [115, 120, 125, 129, 134, 137, 142], 'concat register control')
            detail['non_field_differences'] = diff
        records[r['start']] = detail
    return records


def threshold(folder, prior, predicted):
    image = base.Link(folder / 'probe')
    # The source sets 5,001 instead of 5,000 as the slow path threshold.
    known = dict(zip(EVM, (830, 750, 769), strict=True))
    result = {}
    for start in EVM:
        r = prior[start]
        addresses = {a for name, a in image.elf.symbols.items() if '14or_insert_with' in name
                     and a in image.elf.fdes and image.elf.fdes[a]['end'] - a == r['bytes']}
        require(len(addresses) == 1, 'threshold caller')
        new = image.read(addresses.pop(), r['bytes'])
        fields = [f['offset'] for f in r['fields']]
        original = predicted[start]
        diff = differing(mask(new, fields), mask(original, fields))
        require(diff == [known[start]], 'threshold changed unexpectedly')
        result[hex(start)] = {'offset': diff[0], 'original': original[diff[0]], 'control': new[diff[0]]}
    return result


def parsers(image, target, expected):
    result = {}
    for variant in VARIANTS:
        key = f'BlockReader{len(variant)}{variant}17h'
        addresses = {a for name, a in image.elf.symbols.items() if key in name and a in image.elf.fdes}
        require(len(addresses) == 1, f'parser variant {variant}')
        va = addresses.pop()
        size = image.elf.fdes[va]['end'] - va
        result[variant] = size
        if variant in ('scan', 'scan_keep'):
            code = image.read(va, size)
            require(size == expected['bytes'] and sha(mask(code, [f['offset'] for f in expected['fields']]))
                    == expected['sha256'], 'same-code alternative')
        else:
            require(size != target.elf.fdes[ARCHIVE]['end'] - ARCHIVE, 'unexpected matching parser')
    return result


# Addresses here are descendants of the five callers. Their measurements
# explain accepted and divergent references. None are new root records.
HELPERS = {
    'archive': {
        0x26990d0: [(ARCHIVE, 0x87), (ARCHIVE, 0x9d)],
        0x2697f20: [(ARCHIVE, 0xaa), (0x26990d0, 0x15)],
        0x26985d0: [(ARCHIVE, 0x338)],
        0x26a7a70: [(ARCHIVE, 0x5b4)],
    },
    'tracker': {
        0x3d47d20: [(EVM[0], 0x11e), (EVM[0], 0x1dd)],
        0x3d9e820: [(EVM[0], 0x159), (EVM[1], 0x128), (EVM[2], 0x12e)],
    },
    'slot': {
        0x43bbdb0: [(SLOT, 0x2c2)],
        0x43bd550: [(0x43bbdb0, 0x36)],
        0x3d55e60: [(SLOT, 0x3ee), (SLOT, 0x414)],
        0x3da4c20: [(0x3d55e60, 8)],
        0x3d87230: [(0x3da4c20, 0x8d)],
    },
}


def frame_delta(image, linked, target, node):
    a, b = image.elf.frame(linked), target.elf.frame(node)
    for k in ('cie', 'personality', 'lsda', 'types'):
        require(a[k] == b[k], f'changed descendant {k}')
    # Two secondary functions can have extra DW_CFA_nop padding after
    # the full node program at a new address. Preserve the exact delta.
    x, y = a['cfa'], b['cfa']
    require(refs.uc.trimmed(x) == refs.uc.trimmed(y) and abs(len(x)-len(y)) in (0, 4),
            'changed descendant FDE')
    return len(x) - len(y)


def nested_field(image, linked, f, target):
    ref = f['compiled']
    if 'arms' in ref:
        dest, imp = image.destination(linked, f['offset'], f['kind'], f['delta'])
        raw = image.read(dest, 4*len(ref['arms']))
        arms = [dest + n - linked for n, in struct.iter_unpack('<i', raw)]
        require(not imp and arms == ref['arms'], 'linked jump table')
    else:
        linked_field(image, linked, f, target)


def nested(target, folder, selected, library):
    result = {}
    for group, specs in HELPERS.items():
        case = folder / group
        image = base.Link(case / 'probe')
        addresses = {a: image.caller(selected[a]) for a in GROUPS[group]}
        # Follow the linked calls first. Identical symbol names can exist at
        # distinct addresses in a linked binary, especially after ThinLTO.
        for node, parents in specs.items():
            for parent, off in parents:
                start = addresses[parent]
                kind, opcode = (9, b'\xff\x15') if (parent, off) == (SLOT, 0x2c2) else (4, b'\xe8')
                for obj, pc in ((target, parent), (image, start)):
                    require(obj.read(pc+off-len(opcode), len(opcode)) == opcode, 'call opcode')
                require(target.destination(parent, off, kind, 0) == (node, None), 'wrong target edge')
                dest, imp = image.destination(start, off, kind, 0)
                require(not imp and addresses.setdefault(node, dest) == dest, 'wrong linked edge')
        rows = refs.windows(case, target, specs, library)
        for row in rows:
            del row['body']
            node = int(row['start'], 16)
            linked = addresses[node]
            expected = row['bytes']
            verify.check(target, row)
            require(image.elf.fdes[linked]['end'] - linked == expected, 'callee length')
            require(refs.plain(image.elf.names[linked]) == row['symbol'], 'callee name')
            code = image.read(linked, expected)
            offsets = [f['offset'] for f in row['fields']]
            require(sha(mask(code, offsets)) == row['sha256'], 'callee code')
            for f in row['fields']:
                nested_field(image, linked, f, target)
            row['cfa_extra'] = frame_delta(image, linked, target, node)
            row['parents'] = [[hex(a), hex(b)] for a, b in specs[node]]
            # Different local copies are admissible only when they agree
            # throughout this measured projection, including every field.
            record, = portable([row])
            require(result.setdefault(row['start'], record) == record, 'ambiguous descendant')
        require(all(hex(node) in result for node in specs), 'missing descendant')
    for addr, rec in result.items():
        ok = sum(f['class'] in refs.SAME for f in rec['fields'])
        print(f"{addr} {rec['bytes']} B, {ok}/{len(rec['fields'])} accepted, "
              f"FDE padding delta {rec['cfa_extra']}")
        for f in rec['fields']:
            if f['class'] not in refs.SAME:
                n = int(f['to'], 16)
                print(f"  +{f['offset']:#x} {f['class']} -> {n:#x} "
                      f"{f['compiled']['size']} vs {target.elf.fdes[n]['end']-n} B")
    return result


def gather(target, folder):
    library = refs.placer.library()
    prior, predictions = baseline(target)
    result = {
        'four_tracker_units': changed_helper(target, folder / 'four', library, EVM, 0x3d9e820, 406),
        'without_reserve': changed_helper(target, folder / 'push', library, [SLOT], 0x43bbdb0, 48),
        'without_wide_append': changed_helper(target, folder / 'narrow', library, [SLOT], 0x43bbdb0, 88),
        'threshold': threshold(folder / 'threshold', prior, predictions),
    }
    selected = {int(r['start'], 16): r for r in json.loads((HERE / 'records.json').read_bytes())}
    archive = base.Link(folder / 'archive/probe')
    result['parser_sizes'] = parsers(archive, target, selected[ARCHIVE])
    result['descendants'] = nested(target, folder, selected, library)
    print('Refused concat in three callers. Refused grow_one lengths 48 and 88.')
    print('Threshold', result['threshold'])
    print('Parsers', result['parser_sizes'])
    return result


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('builds', type=Path, nargs='+')
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    t = refs.Target()
    results = [gather(t, folder) for folder in args.builds]
    result = HERE / 'controls.json'
    if args.write:
        require(len(results) == 2 and results[0] == results[1], 'two control builds must agree')
        result.write_text(json.dumps(results[0], indent=2, sort_keys=True) + '\n')
    require(all(json.loads(result.read_bytes()) == r for r in results), 'control replay')


if __name__ == '__main__':
    main()
