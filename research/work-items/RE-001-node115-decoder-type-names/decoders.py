#!/usr/bin/env python3
"""List node #115 functions that contain a serde-derived decoder of a named type.

serde's derive reports a short sequence with a constant such as
"struct UserState with 9 elements". The code points at a relocated
{text pointer, length} pair, so both the text and its length are exact.

Without options, recompute functions.tsv and records.json from the target and
compare. --write regenerates them. The target is read as data and never run.
"""
import collections, json, re, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'))
import ownership as own  # noqa: E402

NAMED = re.compile(r'(?:tuple struct|struct|tuple variant|struct variant) ([A-Z]\w*)(?:::\w+)? with \d+ elements?')
# Names that a public crate also uses, or too general to attribute.
GENERIC = frozenset('''AccessListItem Cancel Context DecimalString Half Hardfork Header HumanReadableRepr Ignore
InvalidRequest JsonRpcError Level Locus LogData LogUnflattenDeserializer ParamsObject Point Proposal Range Request
Signature Template Time Trigger Vote Withdrawal'''.split())


def text(image, place):
    """The string behind a relocated {pointer, length} pair, or None."""
    target = image.relative.get(place)
    if target is None or not image.within(place, '.data.rel.ro') or not image.within(target, '.rodata'):
        return None
    length, = struct.unpack_from('<Q', image.data, image.offset(place) + 8)
    if not 3 <= length <= 200:
        return None
    at = image.offset(target)
    raw = image.data[at:at + length]
    return raw.decode() if all(32 <= b < 127 for b in raw) else None


def scan():
    """{function: (end, strings, has first-party Location, has any Location)}"""
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    image, fdes, rows = own.graph(8)
    places, extent, found = image.locations(), dict(fdes), {}
    for start, _, _, refs, _ in rows:
        strings = sorted({t for t in (text(image, r) for r in refs) if t and NAMED.fullmatch(t)})
        if strings:
            files = {places[r] for r in refs if r in places}
            found[start] = (extent[start], strings, any(own.component(f, components) for f in files), bool(files))
    return found


def names(strings):
    return {NAMED.fullmatch(t)[1] for t in strings}


def table(found):
    return 'start_va\tend_va\tstrings\n' + ''.join(
        f'{s:#x}\t{e:#x}\t{"; ".join(t)}\n' for s, (e, t, _, _) in sorted(found.items()))


def summary(found):
    def total(rows):
        rows = list(rows)
        return {'functions': len(rows), 'bytes': sum(found[s][0] - s for s in rows)}
    general = {s for s in found if names(found[s][1]) & GENERIC}
    every = set().union(*(names(v[1]) for v in found.values()))
    return {'target_sha256': own.SHA, 'all': total(found), 'types': len(every),
            'functions_naming_one_type': sum(len(names(v[1])) == 1 for v in found.values()),
            'generic_names': {**total(general), 'types': len(every & GENERIC)},
            'specific_names': {**total(set(found) - general), 'types': len(every - GENERIC)},
            'with_first_party_location': total(s for s, v in found.items() if v[2]),
            'library_locations_only': total(s for s, v in found.items() if v[3] and not v[2]),
            'no_location': total(s for s, v in found.items() if not v[3])}


def snapshot(found):
    """Registered windows among these functions. The registry grows, so this is only recorded."""
    windows = {w['start']: w for w in own.load_registry(ROOT)['windows']
               if w.get('comparison_mode') != 'extent-mismatch' and w['start'] in found and w['end'] == found[w['start']][0]}
    library = [s for s, w in windows.items() if w.get('dependency')]
    left = [s for s in found if s not in windows]
    size = lambda rows: sum(found[s][0] - s for s in rows)  # noqa: E731
    hidden = [s for s in left if found[s][3] and not found[s][2]]
    return {'unmatched_functions': len(left), 'unmatched_bytes': size(left),
            'unmatched_with_library_locations_only': len(hidden), 'unmatched_with_library_locations_only_bytes': size(hidden),
            'registered_first_party': len(windows) - len(library),
            'registered_as_library': len(library), 'registered_as_library_bytes': size(library)}


def check(records, live, saved, current, readme):
    if saved != current:
        raise ValueError('functions.tsv differs from the target')
    if {k: v for k, v in records.items() if k != 'registry_snapshot'} != live:
        raise ValueError('records.json differs from the target')
    shown = [live['all'], live['specific_names'], live['generic_names'], live['library_locations_only'], live['no_location']]
    for row in shown:
        if f"| {row['functions']:,} | {row['bytes']:,} |" not in readme:
            raise ValueError(f'README lacks {row}')


def main():
    found = scan()
    live, current = summary(found), table(found)
    if sys.argv[1:] == ['--write']:
        (PACKET / 'functions.tsv').write_text(current)
        (PACKET / 'records.json').write_text(json.dumps({**live, 'registry_snapshot': snapshot(found)}, indent=1, sort_keys=True) + '\n')
        return
    records = json.loads((PACKET / 'records.json').read_text())
    saved, readme = (PACKET / 'functions.tsv').read_text(), (PACKET / 'README.md').read_text()
    check(records, live, saved, current, readme)
    first, *rest = sorted(found)
    end, strings, own_file, any_file = found[first]
    trials = [{s: found[s] for s in rest},
              {**found, first: (end, ['struct Other with 1 element'], own_file, any_file)},
              {**found, first: (end + 1, strings, own_file, any_file)}]
    rejected = 0
    for trial in trials:
        try:
            check(records, summary(trial), saved, table(trial), readme)
        except ValueError:
            rejected += 1
    try:
        check(records, live, saved, current, readme.replace(f"{live['all']['bytes']:,}", '1'))
    except ValueError:
        rejected += 1
    if rejected != 4:
        raise SystemExit(f'only {rejected}/4 negative controls rejected')
    print(f"Verified {live['all']['functions']} functions naming {live['types']} types, one type each.")
    print('Negative controls rejected (4/4).')


if __name__ == '__main__':
    main()
