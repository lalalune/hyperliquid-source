#!/usr/bin/env python3
"""Attribute node #115 unwind ranges to components by Locations and callers.

Static analysis only; the captured binary is read as data and never run.

Every `.text` FDE is decoded from its start with Capstone. Three reference
kinds are kept: branches (direct call or jump, and calls or jumps through a
GOT slot), address-taken (`lea`/`mov` of a code address), and pointers from
relocated data. Each FDE then gets one class:

  anchored   references panic Locations from first-party files of exactly one
             component (patterns in research/components.json)
  mixed      references first-party Locations of several components
  dependency is a registered dependency window with this exact extent
  exclusive  no first-party Location and no registered dependency identity, and
             every incoming reference comes from anchored or exclusive FDEs of
             one component
  foreign    references only z_forks, z_vendor or Rust sysroot Locations and is
             not exclusive. First-party code that inlines a library looks the
             same, so this is not evidence of dependency ownership
  shared     reached, but not from a single component
  table      only reached through relocated data (vtables, callbacks)
  unreached  no incoming reference found

`exclusive` states who uses a function, not which source file defined it: a
standard-library generic instantiated for one component is exclusive too.
"""
import argparse, bisect, collections, functools, hashlib, json, multiprocessing, re, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from catalogue import owner  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINCODE = 'z_forks/bincode-fork/src/'
FIRST_PARTY = ('base/', 'db/', 'evm_rpc/', 'global_constants/', 'info_server/', 'l1/', 'net_utils/', 'node/')
RIP = re.compile(r'\[rip ([+-]) (0x[0-9a-f]+|\d+)\]')


def component(path, components):
    """Component for a Location path, or None outside the first-party scopes."""
    if path.startswith(BINCODE):
        return owner('bincode_fork/' + path[len(BINCODE):], components)
    if path.startswith(FIRST_PARTY):
        return owner(path.replace('/src/', '/', 1), components)
    return None


class Image:
    def __init__(self, data):
        self.data = data
        if hashlib.sha256(data).hexdigest() != SHA:
            raise ValueError('Target #115 SHA-256 mismatch')
        shoff, = struct.unpack_from('<Q', data, 40)
        size, count, names = struct.unpack_from('<HHH', data, 58)
        raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * size) for i in range(count)]
        strings = raw[names][4]
        self.sections = {}
        for item in raw:
            start = strings + item[0]
            self.sections[data[start:data.index(0, start)].decode()] = (item[3], item[4], item[5])
        _, off, length = self.sections['.rela.dyn']
        self.relative = {}
        for i in range(length // 24):
            place, info, addend = struct.unpack_from('<QQq', data, off + i * 24)
            if info & 0xffffffff == 8:
                self.relative[place] = addend

    def offset(self, va):
        for base, off, size in self.sections.values():
            if base and base <= va < base + size:
                return off + va - base
        raise ValueError(f'Unmapped address {va:#x}')

    def within(self, va, name):
        base, _, size = self.sections[name]
        return base <= va < base + size

    def locations(self):
        """Relocated 24-byte core::panic::Location records: address -> source path."""
        found = {}
        for place, text in self.relative.items():
            if not self.within(place, '.data.rel.ro') or not self.within(text, '.rodata'):
                continue
            if place + 8 in self.relative or place + 16 in self.relative:
                continue
            length, line, column = struct.unpack_from('<QII', self.data, self.offset(place) + 8)
            if not (4 <= length <= 256 and 1 <= line <= 50000 and 1 <= column <= 5000):
                continue
            at = self.offset(text)
            path = self.data[at:at + length]
            if path.endswith(b'.rs') and all(32 <= b < 127 for b in path):
                found[place] = path.decode()
        return found


def load_fdes(data):
    _, records, _ = fde_extents(data)
    rows = sorted((r['start'], r['end']) for r in records if r['section'] == '.text')
    if any(a[1] > b[0] for a, b in zip(rows, rows[1:])):
        raise ValueError('Overlapping .text unwind ranges')
    return rows


_image = None


def decode(chunk):
    """Return (start, branch targets, address-taken targets, data refs, undecoded bytes)."""
    import capstone
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for start, end in chunk:
        off = _image.offset(start)
        branches, taken, data_refs, reached = set(), set(), set(), start
        for address, size, name, operands in engine.disasm_lite(_image.data[off:off + end - start], start):
            reached = address + size
            if operands.startswith('0x') and (name == 'call' or name[0] == 'j'):
                target = int(operands, 16)
                if not start <= target < end:
                    branches.add(target)
                continue
            match = RIP.search(operands)
            if not match:
                continue
            delta = int(match[2], 0)
            target = address + size + (delta if match[1] == '+' else -delta)
            slot = _image.relative.get(target)
            if name in ('call', 'jmp'):
                if slot is not None:
                    branches.add(slot)
            elif name == 'lea':
                (taken if _image.within(target, '.text') else data_refs).add(target)
            elif slot is not None and _image.within(slot, '.text') and _image.within(target, '.got'):
                taken.add(slot)
            elif slot is not None and _image.within(target, '.got'):
                data_refs.add(slot)
        out.append((start, branches, taken, data_refs, end - reached))
    return out


@functools.lru_cache(maxsize=1)
def graph(workers):
    global _image
    _image = Image(TARGET.read_bytes())
    fdes = load_fdes(_image.data)
    chunks = [fdes[i:i + 400] for i in range(0, len(fdes), 400)]
    context = multiprocessing.get_context('fork')
    with context.Pool(workers) as pool:
        rows = [row for part in pool.imap(decode, chunks) for row in part]
    return _image, fdes, rows


def classify(image, fdes, rows, components, windows):
    starts = [s for s, _ in fdes]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    locations = image.locations()
    files = {}
    for start, _, _, data_refs, _ in rows:
        hit = {locations[ref] for ref in data_refs if ref in locations}
        if hit:
            files[start] = hit
    incoming, pointed = collections.defaultdict(set), set()
    for start, branches, taken, _, _ in rows:
        for target in branches | taken:
            owner_start = containing(target)
            if owner_start is not None and owner_start != start:
                incoming[owner_start].add(start)
    for place, target in image.relative.items():
        if image.within(target, '.text') and not image.within(place, '.got'):
            owner_start = containing(target)
            if owner_start is not None:
                pointed.add(owner_start)
    extent = dict(fdes)
    dependency = {w['start'] for w in windows
                  if w.get('dependency') and w.get('comparison_mode') != 'extent-mismatch'
                  and extent.get(w['start']) == w['end']}

    label = {}
    conflicts = []
    for start in starts:
        private = {component(p, components) for p in files.get(start, ())} - {None}
        if private and start in dependency:
            conflicts.append(start)
        if start in dependency:
            label[start] = ('dependency', None)
        elif len(private) == 1:
            label[start] = ('anchored', next(iter(private)))
        elif private:
            label[start] = ('mixed', None)
    changed = True
    while changed:
        changed = False
        for start in starts:
            if start in label or start in pointed or not incoming[start]:
                continue
            owners = {label.get(caller, ('open', None)) for caller in incoming[start]}
            names = {name for _, name in owners}
            if len(names) == 1 and None not in names:
                label[start] = ('exclusive', names.pop())
                changed = True
    for start in starts:
        if start not in label:
            kind = ('foreign' if start in files else 'shared' if incoming[start] else 'table' if start in pointed else 'unreached')
            label[start] = (kind, None)
    return label, incoming, pointed, files, conflicts


def agreement(label, fdes, windows):
    """Compare with component labels already reviewed in byte-windows.json."""
    extent = dict(fdes)
    table = collections.defaultdict(collections.Counter)
    for window in windows:
        if window.get('dependency') or window.get('comparison_mode') == 'extent-mismatch':
            continue
        if extent.get(window['start']) != window['end']:
            continue
        kind, name = label[window['start']]
        if name:
            table[kind]['same' if name == window['component'] else 'different'] += 1
            if name != window['component']:
                table[f'{kind}_pairs'][f"{window['component']} registered, {name} here"] += 1
        else:
            table[kind]['unassigned'] += 1
    return {key: dict(sorted(value.items())) for key, value in sorted(table.items())}


HELPER_KEYS = ('business', 'extra', 'helper', 'companion')
LISTED_KEYS = ('location', 'src_fdes', 'referencing', 'caller', 'core_book')


def closure_claims():
    """Yield (component, kind, address, name) for functions claimed as gate evidence."""
    progress = json.loads((ROOT / 'research/progress.json').read_text())['components']
    for name, record in progress.items():
        for path in record['evidence']:
            if not path.endswith('records.json'):
                continue
            document = json.loads((ROOT / path).read_text())
            for key, value in document.items():
                if 'fde' not in key.lower() or not isinstance(value, list):
                    continue
                kind = ('named' if any(k in key for k in HELPER_KEYS)
                        else 'listed' if any(k in key for k in LISTED_KEYS) else 'named')
                for item in value:
                    if not isinstance(item, dict):  # same_shape_fdes: addresses of equal-code copies
                        continue
                    start = next((item[k] for k in ('start', 'start_va', 'va', 'fde') if item.get(k)), None)
                    if start is not None:
                        start = int(start, 16) if isinstance(start, str) else start
                        yield name, kind, start, item.get('name') or item.get('role') or ''


def location_functions(fdes, files, components):
    """Functions referencing at least one first-party Location: pure target data."""
    result = {}
    for start, _ in fdes:
        names = {component(p, components) for p in files.get(start, ())} - {None}
        if names:
            result[start] = sorted(names)
    return result


def build(workers=8):
    components = json.loads((ROOT / 'research/components.json').read_text())['components']
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'))
    from owner_moves import before  # the owners of the day these records were made
    windows = before(load_registry(ROOT)['windows'])
    image, fdes, rows = graph(workers)
    label, incoming, pointed, files, _ = classify(image, fdes, rows, components, windows)
    size = {s: e - s for s, e in fdes}
    touching = location_functions(fdes, files, components)
    ids = [c['id'] for c in components]
    claims = list(closure_claims())
    listed = collections.defaultdict(set)
    for name, kind, start, _ in claims:
        if kind == 'listed':
            listed[name].add(start)
    per = {}
    for name in ids:
        mine = {s for s, names in touching.items() if name in names}
        only = {s for s in mine if len(touching[s]) == 1}
        per[name] = {
            'location_functions': len(mine), 'location_bytes': sum(size[s] for s in mine),
            'only_this_component': len(only), 'only_this_component_bytes': sum(size[s] for s in only),
            'closure_list': ('no Location function' if not mine else 'not recorded as a list' if not listed[name] and mine else
                             'equal' if listed[name] == mine else 'different')}
    identities = {w['start']: (w['dependency'], w['label']) for w in windows
                  if w.get('dependency') and w.get('comparison_mode') != 'extent-mismatch'
                  and w['end'] - w['start'] == size.get(w['start'])}
    library = [{'component': name, 'start': hex(start), 'claimed_as': claimed,
                'registered_dependency': identities[start][0], 'registered_label': identities[start][1],
                'contains_component_location': name in touching.get(start, [])}
               for name, _, start, claimed in claims if start in identities]
    kinds = collections.defaultdict(lambda: [0, 0])
    for start, (kind, _) in label.items():
        kinds[kind][0] += 1
        kinds[kind][1] += size[start]
    records = {
        'schema_version': 1, 'issue': 3929, 'target_sha256': SHA,
        'target_data': {
            'text_functions': len(fdes), 'text_function_bytes': sum(size.values()),
            'undecoded_bytes': sum(r[4] for r in rows),
            'location_functions': len(touching),
            'location_function_bytes': sum(size[s] for s in touching),
            'in_one_component': sum(len(n) == 1 for n in touching.values()),
            'components': per},
        'registry_snapshot': {
            'registered_windows': len(windows), 'classes': dict(sorted(kinds.items())),
            'agreement_with_registered_components': agreement(label, fdes, windows),
            'closure_entries_registered_as_library': library}}
    graph_dump = {'label': {hex(k): v for k, v in label.items()},
                  'incoming': {hex(k): sorted(map(hex, v)) for k, v in incoming.items()},
                  'pointed': sorted(map(hex, pointed)),
                  'files': {hex(k): sorted(v) for k, v in files.items()}}
    table = ''.join(f"{s:#x}\t{s + size[s]:#x}\t{','.join(n)}\n" for s, n in sorted(touching.items()))
    return records, 'start_va\tend_va\tcomponents\n' + table, graph_dump


def check(records, table, live, live_table):
    """Target-derived data must match exactly; registry-derived facts may only grow."""
    if records['target_data'] != live['target_data']:
        raise ValueError('Target-derived counts differ from records.json')
    if table != live_table:
        raise ValueError('location-functions.tsv differs from the target')
    if records['target_data']['undecoded_bytes']:
        raise ValueError('Some instructions were not decoded')
    key = 'closure_entries_registered_as_library'
    seen = {(r['component'], r['start']) for r in records['registry_snapshot'][key]}
    now = {(r['component'], r['start']) for r in live['registry_snapshot'][key]}
    if not seen <= now:
        raise ValueError(f'Library identities withdrawn since the snapshot: {sorted(seen - now)}')


def controls(records, table):
    mutations = []
    for path, change in (
            (('location_functions',), 1), (('undecoded_bytes',), 1),
            (('components', 'assets', 'location_functions'), -1)):
        bad = json.loads(json.dumps(records, sort_keys=True))
        node = bad['target_data']
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] += change
        mutations.append((bad, table))
    mutations.append((records, table.replace('\tassets\n', '\trisk\n', 1)))
    bad = json.loads(json.dumps(records, sort_keys=True))
    bad['registry_snapshot']['closure_entries_registered_as_library'].append(
        {'component': 'assets', 'start': '0x1'})
    mutations.append((bad, table))
    rejected = 0
    for candidate, text in mutations:
        try:
            check(candidate, text, records, table)
        except ValueError:
            rejected += 1
    if rejected != len(mutations):
        raise AssertionError(f'Only {rejected}/{len(mutations)} negative controls rejected')
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--workers', type=int, default=8)
    parser.add_argument('--write', action='store_true', help='regenerate records.json and the table')
    parser.add_argument('--dump', type=Path, help='write the full reference graph as JSON for queries')
    args = parser.parse_args()
    live, live_table, dump = build(args.workers)
    records_path, table_path = PACKET / 'records.json', PACKET / 'location-functions.tsv'
    if args.dump:
        args.dump.write_text(json.dumps(dump, sort_keys=True))
    if args.write:
        records_path.write_text(json.dumps(live, indent=1, sort_keys=True) + '\n')
        table_path.write_text(live_table)
    records, table = json.loads(records_path.read_text()), table_path.read_text()
    check(records, table, live, live_table)
    data, rejected = records['target_data'], controls(records, table)
    print(f"Verified {data['text_functions']} .text unwind ranges, {data['undecoded_bytes']} undecoded bytes; "
          f"{data['location_functions']} reference first-party Locations, "
          f"{data['in_one_component']} of them from one component.")
    print(f'Negative controls rejected ({rejected}/5).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'ownership: {error}', file=sys.stderr)
        sys.exit(1)
