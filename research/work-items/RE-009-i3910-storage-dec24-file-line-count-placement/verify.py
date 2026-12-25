#!/usr/bin/env python3
"""Blind placement of the file line count 0x1500e50 of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are those of deep.py (RE-009-node115-storage-4of4-dec24-raw-equal-wave3) and two more; build, records and
command line are those of raw_equal.py (RE-006-node115-transport-4of4-dec24-raw-equal-wave1).

  joined      the linker keeps the unmerged constants of one object in order. A constant with several copies in .rodata is
              searched together with the constant next to it; the joined bytes must occur once. The record lists them and
              the field's offset into its constant (value + addend + 4), so a field naming the interior replays too.
  bracket     of several functions with the code of a callee, the one that the nearest field before and the nearest field
              after the window name, if both name the same one and lie within 16 KiB (heuristic; its error rate, measured
              on all of #115, is in README.md). The record lists the two fields, then all the copies.
"""
import copy
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3'))
import deep  # noqa: E402

raw_equal, require = deep.raw_equal, deep.placer.uc.require
MERGE = 0x10
SPAN = 0x4000
WINDOW = 0x1500e50
# The harness static that stands for the cached argument cell of RE-001-node115-foundation-build-mode.
deep.Placer.CELLS = {'_RNvNtCs26GiaAPYswP_4base10build_mode9ARGUMENTS': 0x64f01c0}


def rodata(node):
    s = node.target.secs['.rodata']
    return s['address'], node.data[s['offset']:s['offset'] + s['size']]


def once(node, text):
    """The address of bytes that occur once in .rodata."""
    base, data = rodata(node)
    at = data.find(text)
    return base + at if at >= 0 and data.find(text, at + 1) < 0 else None


def bracket(node, copies):
    """(field before, field after, address) around the window, or None."""
    fields = sorted((p, va) for va, places in node.references(set(copies)).items() for p in places
                    if not node.is_measured(p))
    before, after = [f for f in fields if f[0] < WINDOW], [f for f in fields if f[0] > WINDOW]
    if not before or not after or before[-1][1] != after[0][1] or after[0][0] - before[-1][0] > SPAN:
        return None
    return before[-1][0], after[0][0], after[0][1]


class Placer(deep.Placer):
    def constant(self, obj, sec):
        """Bytes of a constant section without alignment, merging or relocations."""
        return 0 < sec < len(obj.sh) and obj.section_name(sec).startswith('.rodata..L') and obj.sh[sec][8] <= 1 and \
            not obj.sh[sec][2] & MERGE and not obj.relocations(sec) and obj.section(sec)

    def joined(self, obj, index, add):
        _, owner, sec, value, _, _ = self.symbol(obj, index)
        constant = self.constant(owner, sec) if owner is not None else None
        offset = value + add + 4
        if not constant or not 0 <= offset < len(constant):
            return None
        for first in (sec, sec - 1):
            pair = [self.constant(owner, first), self.constant(owner, first + 1)]
            va = once(self.node, pair[0] + pair[1]) if all(pair) else None
            if va is not None:
                return va + (len(pair[0]) if first < sec else 0) + value + add, [p.hex() for p in pair], sec - first, offset
        return None

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        for row in rows:
            found = row[3] in ('near', 'near-ref', 'sibling', '') and self.joined(obj, *fields[row[0]])
            if found and (not row[5] or found[0] in row[5]):
                row[3:] = ['joined', found[0], [*found[1], found[2], found[3]]]
            callee = row[3] in ('near', 'sibling') and self.entry(obj, *fields[row[0]])
            copies = self.addresses(callee) if callee else []
            around = bracket(self.node, copies) if len(copies) > 1 else None
            if around:
                row[3:] = ['bracket', around[2] - 4, [*around[:2], *copies]]
        return rows


def verdict(node, row, body):
    """The check of deep.py, after the joined constants and the neighbours were looked up again."""
    plain = dict(row, fields=[dict(f) for f in row['fields']])
    for f in plain['fields']:
        if f['rule'] == 'joined':
            where = f"{row['start']}+{f['offset']:#x}"
            first, second, place, offset = f['copies']
            pair = bytes.fromhex(first), bytes.fromhex(second)
            va = once(node, pair[0] + pair[1])
            require(va is not None, f'{where}: the joined constants do not occur once')
            require(type(place) is int and place in (0, 1) and type(offset) is int
                    and 0 <= offset < len(pair[place]), f'{where}: offset outside the selected constant')
            require(f['value'] == va + (len(pair[0]) if place else 0) + offset - 4, f'{where}: not the joined constant')
            f['rule'], f['copies'] = 'content', []
        elif f['rule'] == 'bracket':
            where, (before, after, *copies) = f"{row['start']}+{f['offset']:#x}", f['copies']
            require(bracket(node, copies) == (before, after, f['value'] + 4), f'{where}: not what the neighbours name')
            f['rule'], f['copies'] = 'witness', []
    deep.verdict(node, plain, body)


def controls(node, rows, bodies, common=raw_equal.controls):
    """The ten controls of raw_equal.py and nine for the two rules of this packet."""
    common(node, rows, bodies)
    at = {f['rule']: i for i, f in enumerate(rows[0]['fields'])}
    other = next(va for va in rows[0]['fields'][at['bracket']]['copies'][2:]
                 if va != rows[0]['fields'][at['bracket']]['value'] + 4)
    for name, change in {'joined value': lambda f: f.update(value=f['value'] ^ 1),
                         'joined order': lambda f: f.update(copies=[f['copies'][1], f['copies'][0], *f['copies'][2:]]),
                         'joined place': lambda f: f.update(copies=[*f['copies'][:2], 1 - f['copies'][2], f['copies'][3]]),
                         'joined offset': lambda f: f.update(copies=[*f['copies'][:3], f['copies'][3] ^ 1]),
                         'bracket value': lambda f: f.update(value=f['value'] ^ 1),
                         'bracket other copy': lambda f: f.update(value=other - 4),
                         'bracket neighbour': lambda f: f.update(copies=[f['copies'][0] + 1, *f['copies'][1:]])}.items():
        row = copy.deepcopy(rows[0])
        change(row['fields'][at[name.split()[0]]])
        raw_equal.reject(name, node, row, bodies[0])
    # Keep the resolved address unchanged while naming the other constant.
    for i, field in enumerate(rows[0]['fields']):
        if field['rule'] != 'joined':
            continue
        row = copy.deepcopy(rows[0])
        copies = row['fields'][i]['copies']
        copies[3] += len(bytes.fromhex(copies[0])) * (1 if copies[2] else -1)
        copies[2] = 1 - copies[2]
        raw_equal.reject(f"joined cross-boundary +{field['offset']:#x}", node, row, bodies[0])


spec = importlib.util.spec_from_file_location(
    'line_count_unwind', HERE.parent / 'RE-009-i3910-storage-dec24-file-line-count-unwind/verify.py')
unwind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unwind)
HARNESSES = {'file-line-count': (unwind.file_line_count, 'app')}
WINDOWS = {WINDOW: ('file-line-count', None, None)}
raw_equal.placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'foundation', WINDOWS, HARNESSES))
