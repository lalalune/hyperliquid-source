#!/usr/bin/env python3
"""List the data, jump tables and exception tables used by registered l1-shared windows.

Static analysis only; the captured binary is read as data and never run.
records.json freezes the window list, so later registrations do not change the result.
"""
import argparse, collections, copy, json, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership')]
import capstone  # noqa: E402
import ownership as base  # noqa: E402
from byte_progress import load_registry  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

COPIES = ('0x1b3e730', '0x30d1c60', '0x4975380')


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def lsda(image, record):
    """Call sites of one exception table; ranges and landing pads are function offsets."""
    data, at = image.data, image.offset(record['lsda'])
    size = record['end'] - record['start']
    if data[at] != 0xff:
        raise ValueError('Landing-pad base present; not handled')
    types, at = data[at + 1], at + 2
    if types != 0xff:
        _, at = uleb(data, at)
    if data[at] != 1:
        raise ValueError('Call-site encoding is not uleb128')
    length, at = uleb(data, at + 1)
    end, sites, last = at + length, [], 0
    while at < end:
        start, at = uleb(data, at)
        span, at = uleb(data, at)
        pad, at = uleb(data, at)
        action, at = uleb(data, at)
        if start < last or start + span > size or pad >= size:
            raise ValueError('Call site outside its function')
        last = start + span
        sites.append([start, span, pad, action])
    if at != end:
        raise ValueError('Call-site table length mismatch')
    return {'has_type_table': types != 0xff, 'call_sites': len(sites),
            'landing_pads': len({s[2] for s in sites if s[2]}),
            'catching_sites': sum(s[3] != 0 for s in sites)}


def jump_tables(image, start, end):
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    at = image.offset(start)
    code = list(engine.disasm_lite(image.data[at:at + end - start], start))
    boundary = {c[0] for c in code}
    found = []
    for i, (address, _, name, operand) in enumerate(code):
        if name != 'jmp' or operand.startswith('0x') or '[' in operand:
            continue
        before = code[max(0, i - 8):i]
        if not any(c[2] == 'movsxd' and '*4]' in c[3] for c in before[-3:]):
            continue
        for a, size, mnemonic, text in reversed(before):
            match = base.RIP.search(text)
            if mnemonic == 'lea' and match:
                delta = int(match[2], 0)
                guard = [int(x[3].split(', ')[1], 0) + 1 for x, y in zip(before, before[1:])
                         if x[2] == 'cmp' and y[2] == 'ja' and x[3].split(', ')[1][0].isdigit()]
                found.append((address, a + size + (delta if match[1] == '+' else -delta), guard[-1:] or None))
                break
        else:
            raise ValueError(f'No table address for {address:#x}')
    bases = {t for _, t, _ in found}
    result = []
    for address, table, guard in found:
        offsets = []
        while not (offsets and (table + 4 * len(offsets) in bases or guard == [len(offsets)])):
            relative, = struct.unpack_from('<i', image.data, image.offset(table) + 4 * len(offsets))
            if table + relative not in boundary:
                break
            offsets.append(table + relative - start)
        if guard and guard != [len(offsets)]:
            raise ValueError(f'{table:#x}: {len(offsets)} entries, guard allows {guard[0]}')
        known = 'guard' if guard else 'next table' if table + 4 * len(offsets) in bases else 'upper bound'
        result.append({'jump': hex(address), 'table': hex(table), 'entries': len(offsets),
                       'length_from': known, 'targets': offsets})
    return result


def build(windows=None):
    image = base.Image(base.TARGET.read_bytes())
    base._image = image
    _, records, _ = fde_extents(image.data)
    unwind = {r['start']: r for r in records}
    if windows is None:
        windows = sorted(hex(w['start']) for w in load_registry(ROOT)['windows']
                         if w['component'] == 'l1-shared' and w['target'] == 'node115' and not w.get('dependency')
                         and unwind.get(w['start'], {}).get('end') == w['end'])
    chosen = sorted(int(s, 16) for s in windows)
    located = image.locations()
    refs = collections.defaultdict(set)
    for _, _, _, data_refs, missing in base.decode([(s, unwind[s]['end']) for s in chosen]):
        if missing:
            raise ValueError('Undecoded bytes')
        for ref in data_refs:
            for name, (va, _, size) in image.sections.items():
                if va and va <= ref < va + size:
                    refs['panic Location' if ref in located else name].add(ref)
    tables = {hex(s): found for s in chosen if (found := jump_tables(image, s, unwind[s]['end']))}
    handlers = {hex(s): lsda(image, unwind[s]) for s in chosen if unwind[s]['lsda']}
    return {'schema_version': 1, 'issue': 3914, 'target_sha256': base.SHA, 'windows': [hex(s) for s in chosen],
            'data_addresses': {k: [hex(a) for a in sorted(v)] for k, v in sorted(refs.items())},
            'jump_tables': tables, 'exception_tables': handlers}


def check(records, live):
    if records != live:
        raise ValueError('records.json differs from the target')
    tables = records['jump_tables']
    first = [(t['entries'], t['targets']) for t in tables[COPIES[0]]]
    for other in COPIES[1:]:
        if [(t['entries'], t['targets']) for t in tables[other]] != first:
            raise ValueError('The three decoder copies do not share jump-table targets')


def controls(records, live):
    def table(r): r['jump_tables'][COPIES[0]][0]['targets'][0] += 1
    def count(r): r['jump_tables']['0x46f3fc0'][0]['entries'] += 1
    def site(r): next(iter(r['exception_tables'].values()))['call_sites'] += 1
    def drop(r): r['data_addresses']['.rodata'].pop()
    rejected = 0
    for change in (table, count, site, drop):
        bad = copy.deepcopy(records)
        change(bad)
        try:
            check(bad, live)
        except ValueError:
            rejected += 1
    bad = copy.deepcopy(live)
    table(bad)
    try:
        check(bad, bad)
    except ValueError:
        rejected += 1
    if rejected != 5:
        raise ValueError(f'Only {rejected}/5 negative controls rejected')
    return rejected


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-i3914-l1-shared-data-surface/verify.py', '339 windows', '  .data: 7 addresses', '  .data.rel.ro: 26 addresses', '  .rodata: 180 addresses', '  panic Location: 58 addresses', '  0x1543ce0 table 0x466ca8: 22 entries, 5 targets, length from guard', '  0x1553730 table 0x466d40: 4 entries, 4 targets, length from upper bound', '  0x1b3e730 table 0x576178: 225 entries, 17 targets, length from next table', '  0x1b3e730 table 0x5764fc: 18 entries, 9 targets, length from guard', '  0x1b3e730 table 0x576544: 225 entries, 17 targets, length from next table', '  0x1b3e730 table 0x5768c8: 14 entries, 14 targets, length from upper bound', '  0x27409a0 table 0x5f47f8: 14 entries, 11 targets, length from guard', '  0x30d1c60 table 0x68a4fc: 225 entries, 17 targets, length from next table', '  0x30d1c60 table 0x68a880: 18 entries, 9 targets, length from guard', '  0x30d1c60 table 0x68a8c8: 225 entries, 17 targets, length from next table', '  0x30d1c60 table 0x68ac4c: 14 entries, 14 targets, length from upper bound', '  0x41fc6d0 table 0x7c71d0: 14 entries, 11 targets, length from guard', '  0x46f3fc0 table 0x7d92d4: 4 entries, 4 targets, length from upper bound', '  0x4975380 table 0x84449c: 225 entries, 17 targets, length from next table', '  0x4975380 table 0x844820: 18 entries, 9 targets, length from guard', '  0x4975380 table 0x844868: 225 entries, 17 targets, length from next table', '  0x4975380 table 0x844bec: 14 entries, 14 targets, length from upper bound', '  0x4d62170 table 0x913990: 14 entries, 11 targets, length from guard', '  0x57c3c90 table 0x935158: 22 entries, 5 targets, length from guard', '  exception tables: 44, 249 call sites, 123 landing pads, 31 with an action, 26 with a type table', 'Negative controls rejected (5/5).', '', '$ python3 -m unittest -v tests.test_l1_shared_data_surface_115', 'test_records_reproduce_and_controls_are_rejected (tests.test_l1_shared_data_surface_115.L1SharedDataSurface115.test_records_reproduce_and_controls_are_rejected) ... ok', '', '----------------------------------------------------------------------', 'Ran 1 test in Ns', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--write', action='store_true', help='refreeze the window list and records.json')
    args = parser.parse_args()
    path = PACKET / 'records.json'
    if args.write:
        path.write_text(json.dumps(build()) + '\n')
    records = json.loads(path.read_text())
    live = build(records['windows'])
    check(records, live)
    print(f"{len(records['windows'])} windows")
    for name, found in records['data_addresses'].items():
        print(f'  {name}: {len(found)} addresses')
    for start, found in records['jump_tables'].items():
        for t in found:
            print(f"  {start} table {t['table']}: {t['entries']} entries, "
                  f"{len(set(t['targets']))} targets, length from {t['length_from']}")
    rows = records['exception_tables'].values()
    print(f"  exception tables: {len(rows)}, {sum(r['call_sites'] for r in rows)} call sites, "
          f"{sum(r['landing_pads'] for r in rows)} landing pads, {sum(r['catching_sites'] for r in rows)} with an action, "
          f"{sum(r['has_type_table'] for r in rows)} with a type table")
    print(f'Negative controls rejected ({controls(records, live)}/5).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'verify: {error}', file=sys.stderr)
        sys.exit(1)
