#!/usr/bin/env python3
"""Say what each uncompared function allocated to foundation in node #115 is, and on what evidence.

Static analysis only; the target is read as data and never run. functions.tsv lists the 3,300 functions that
the 2026-12-17 work allocation gave to foundation. The allocation used address proximity, so it proves nothing
about ownership. Each function gets the first class that applies:

  base-location     its first-party panic Locations are all in base/src (component foundation)
  other-location    it references a first-party Location of another component, alone or mixed with base
  named-type        it loads a derived decoder's expectation text, such as 'struct X with 3 elements'
  map-reader        it loads the text 'duplicate key' that the base map visitor reports
  family            registered windows with the same instructions after masking immediates and displacements
                    agree on one owner
  family-conflict   such windows exist but disagree on the owner
  library-location  it references only vendored, forked or sysroot Locations
  open              none of these

The default run rechecks extents and target-derived classes. Owners taken from the window registry are a
snapshot, because the registry grows.
"""
import argparse, collections, hashlib, json, multiprocessing, re, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

TYPE = re.compile(r'^(tuple )?(struct|enum)( variant)? .+ with [0-9]+ elements?$')
NUMBER = re.compile(r'-?0x[0-9a-f]+|(?<![a-z0-9])[0-9]+(?![a-z])')
MIN_INSTRUCTIONS = 8  # shorter bodies say nothing about their source
COLUMNS = ('start_va', 'end_va', 'class', 'owner', 'evidence', 'shape')


def features(image, start, end):
    """(instruction count, exact shape, immediate-masked shape, data references) of one function."""
    import capstone
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    offset, exact, loose, data = image.offset(start), [], [], set()
    for address, size, name, operands in engine.disasm_lite(image.data[offset:offset + end - start], start):
        if operands.startswith('0x') and (name == 'call' or name[0] == 'j'):
            target = int(operands, 16)
            inside = start <= target < end
            exact.append(f'{name} L{target - start}' if inside else f'{name} X')
            loose.append(f'{name} L' if inside else f'{name} X')
            continue
        match = ownership.RIP.search(operands)
        if match and name == 'lea':
            data.add(address + size + int(match[2], 0) * (1 if match[1] == '+' else -1))
        masked = ownership.RIP.sub('[R]', operands)
        exact.append(f'{name} {masked}')
        loose.append(name + ' ' + NUMBER.sub('N', masked).replace(' - ', ' + ').replace(' + N', ''))
    digest = [hashlib.blake2b(chr(10).join(x).encode(), digest_size=8).hexdigest() for x in (exact, loose)]
    return len(exact), digest[0], digest[1], data


def texts(image, data):
    """Relocated {pointer, length} strings reached by lea."""
    for place in sorted(data):
        at = image.relative.get(place)
        if at is None or not image.within(at, '.rodata'):
            continue
        length, = struct.unpack_from('<Q', image.data, image.offset(place) + 8)
        if 0 < length < 200:
            raw = image.data[image.offset(at):image.offset(at) + length]
            if all(32 <= b < 127 for b in raw):
                yield raw.decode()


def crate(path):
    match = re.search(r'(?:z_vendor|z_forks|library)/([^/]+)', path)
    return match[1] if match else path


def facts(image, locations, components, start, end):
    """Class inputs that come from the target alone."""
    count, exact, loose, data = features(image, start, end)
    files = sorted({locations[x] for x in data if x in locations})
    owners = sorted({ownership.component(f, components) for f in files} - {None})
    types = sorted({t for t in texts(image, data) if TYPE.match(t)})
    key = b'duplicate key'
    reader = any(image.within(x, '.rodata') and image.data[image.offset(x):image.offset(x) + len(key)] == key
                 for x in data)
    if owners:
        kind = 'base-location' if owners == ['foundation'] else 'other-location'
        why = ' '.join(f for f in files if ownership.component(f, components))
    elif types:
        kind, why = 'named-type', '; '.join(types)
    elif reader:
        kind, why = 'map-reader', 'duplicate key'
    elif files:
        kind, why = 'library-location', ' '.join(sorted({crate(f) for f in files}))
    else:
        kind, why = 'open', ''
    return {'count': count, 'exact': exact, 'loose': loose, 'kind': kind, 'why': why, 'owners': owners}


_state = None


def work(rows):
    return [(s, e, facts(*_state, s, e)) for s, e in rows]


def scan(rows, workers):
    global _state
    image = ownership.Image(ownership.TARGET.read_bytes())
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    _state = image, image.locations(), components
    parts = [rows[i:i + 200] for i in range(0, len(rows), 200)]
    with multiprocessing.get_context('fork').Pool(workers) as pool:
        return {s: (e, f) for part in pool.imap(work, parts) for s, e, f in part}


def listed():
    lines = (PACKET / 'functions.tsv').read_text().splitlines()
    return [dict(zip(COLUMNS, line.split('\t'))) for line in lines[1:]]


def identity(window):
    return 'dependency:' + window['dependency'] if window.get('dependency') else window['component']


def family(start, found, loose, reviewed, other_shape=False):
    """Owners of registered windows with the same immediate-masked instructions."""
    fact = found[start][1]
    if fact['count'] < MIN_INSTRUCTIONS:
        return set()
    return {reviewed[x] for x in loose[fact['loose']]
            if x != start and not (other_shape and found[x][1]['exact'] == fact['exact'])}


def holdout(found, loose, reviewed):
    """Apply the family rule to reviewed windows, ignoring copies of the same exact shape."""
    result = {'first_party': collections.Counter(), 'dependency': collections.Counter()}
    for start, owner in reviewed.items():
        library = owner.startswith('dependency:')
        guess = family(start, found, loose, reviewed, True)
        if len(guess) == 1:
            name = guess.pop()
            key = ('same_owner' if name == owner else
                   'same_side' if name.startswith('dependency:') == library else 'wrong_side')
        else:
            key = 'conflict' if guess else 'no_family'
        result['dependency' if library else 'first_party'][key] += 1
    return {side: dict(sorted(counts.items())) for side, counts in result.items()}


def tally(table):
    result = {'class': collections.defaultdict(lambda: [0, 0]), 'owner': collections.defaultdict(lambda: [0, 0])}
    for row in table:
        for column, counts in result.items():
            counts[row[column]][0] += 1
            counts[row[column]][1] += int(row['end_va'], 16) - int(row['start_va'], 16)
    return {column: dict(sorted(counts.items())) for column, counts in result.items()}


def write(workers):
    rows = [(int(r['start_va'], 16), int(r['end_va'], 16)) for r in listed()]
    fdes = ownership.load_fdes(ownership.TARGET.read_bytes())
    extent = dict(fdes)
    if any(extent.get(s) != e for s, e in rows):
        raise ValueError('A listed function is not an unwind range')
    found = scan(fdes, workers)
    reviewed = {w['start']: identity(w) for w in ownership.load_registry(ROOT)['windows']
                if w['target'] == 'node115' and w.get('comparison_mode') != 'extent-mismatch'
                and extent.get(w['start']) == w['end']}
    by_type, loose, readers = collections.defaultdict(set), collections.defaultdict(list), collections.Counter()
    for start, owner in reviewed.items():
        fact = found[start][1]
        if fact['kind'] == 'named-type' and not owner.startswith('dependency:'):
            by_type[fact['why']].add(owner)
        if fact['kind'] == 'map-reader':
            readers[owner] += 1
        loose[fact['loose']].append(start)
    table = []
    for start, end in rows:
        fact = found[start][1]
        kind, why, owner = fact['kind'], fact['why'], ''
        if fact['owners']:
            owner = '+'.join(fact['owners'])
        elif kind == 'named-type':
            owner = '/'.join(sorted(by_type[why]))
        elif kind == 'map-reader':
            owner = 'foundation'
        else:
            names = sorted(family(start, found, loose, reviewed))
            if names:
                kind, why = ('family' if len(names) == 1 else 'family-conflict'), ' '.join(names)
                owner = why if len(names) == 1 else ''
        table.append(dict(zip(COLUMNS, (hex(start), hex(end), kind, owner or '?', why or '-', fact['exact']))))
    lines = ['\t'.join(COLUMNS)] + ['\t'.join(row[c] for c in COLUMNS) for row in table]
    (PACKET / 'functions.tsv').write_text(chr(10).join(lines) + chr(10))
    counts = tally(table)
    records = {
        'schema_version': 1, 'issue': 3906, 'target_sha256': ownership.SHA,
        'functions': len(rows), 'bytes': sum(e - s for s, e in rows),
        'classes': counts['class'], 'owners': counts['owner'],
        'registry_snapshot': {'whole_function_windows': len(reviewed),
                              'map_reader_windows_by_owner': dict(readers.most_common()),
                              'family_rule_holdout': holdout(found, loose, reviewed)}}
    (PACKET / 'records.json').write_text(json.dumps(records, indent=1, sort_keys=True) + chr(10))


def check(table, found):
    """Raise unless every row's target-derived facts hold."""
    seen = set()
    for row in table:
        start, end = int(row['start_va'], 16), int(row['end_va'], 16)
        if start in seen or start not in found or found[start][0] != end:
            raise ValueError(f'Bad or repeated extent at {start:#x}')
        seen.add(start)
        fact = found[start][1]
        if row['class'] in ('family', 'family-conflict'):
            same = fact['kind'] in ('library-location', 'open')
        else:
            same = (row['class'], row['evidence']) == (fact['kind'], fact['why'] or '-')
        if not same or row['shape'] != fact['exact']:
            raise ValueError(f'Class or shape differs at {start:#x}')
        if fact['owners'] and row['owner'] != '+'.join(fact['owners']):
            raise ValueError(f'Owner differs at {start:#x}')


def controls(table, found):
    """Corrupt one row at a time; every corruption must be rejected."""
    changes = [('map-reader', 'class', 'open'), ('named-type', 'evidence', 'struct Nothing with 1 element'),
               ('other-location', 'owner', 'foundation'), ('open', 'class', 'map-reader'),
               ('open', 'end_va', '0x1'), ('library-location', 'shape', '0' * 16)]
    for kind, field, value in changes:
        index = next(i for i, r in enumerate(table) if r['class'] == kind)
        bad = table[:index] + [dict(table[index], **{field: value})] + table[index + 1:]
        try:
            check(bad, found)
        except ValueError:
            continue
        raise AssertionError(f'Control not rejected: {kind} {field}')
    return len(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--write', action='store_true', help='regenerate functions.tsv and records.json')
    args = parser.parse_args()
    if args.write:
        write(args.workers)
    table, records = listed(), json.loads((PACKET / 'records.json').read_text())
    extent = dict(ownership.load_fdes(ownership.TARGET.read_bytes()))
    starts = [int(r['start_va'], 16) for r in table]
    found = scan([(s, extent.get(s, s)) for s in starts], args.workers)
    check(table, found)
    counts = tally(table)
    if counts['class'] != records['classes'] or counts['owner'] != records['owners']:
        raise ValueError('records.json does not match functions.tsv')
    for name, (count, size) in sorted(counts['class'].items(), key=lambda x: -x[1][1]):
        print(f'{name:17} {count:5} functions {size:9,} bytes')
    rejected = controls(table, found)
    print(f'Checked {len(table)} functions against the target; {rejected} of 6 corruptions rejected.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'owner evidence: {error}', file=sys.stderr)
        sys.exit(1)
