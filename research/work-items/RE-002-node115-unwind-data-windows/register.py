#!/usr/bin/env python3
"""RE-002 #11364: data windows over .eh_frame and .gcc_except_table from rebuilt unwind records.

Input: the record bytes that extract.py kept from the rebuilt objects (work/unwind-data/extract/).
For every record whose function has a registered .text window with the same extent:

1. The FDE as compiled. Its link-time fields are computed from addresses and the field's own
   place P in the node (all PC-relative sdata4):
     CIE pointer   P - C   C: the node CIE with the compiled CIE's content and personality
     pc_begin      S - P   S: start of the function's registered .text window
     LSDA pointer  L - P   L: address of the function's exception table (see below)
   The four bytes in the node are never copied. A wrong S, C or L gives a different field.
2. The exception table as compiled. Each type entry is computed as D - P, where D is the DW.ref
   slot that the node's dynamic relocations bind to the compiled entry's symbol. A Rust table is
   taken with the zero bytes that rustc puts after it, up to a multiple of four
   (RE-002-i11364-section-link, rule 1). Records registered before that rule end at the last table byte.

L is read from the node's FDE, so the LSDA pointer only repeats the node. The table at L is
compared on its own, byte for byte. summary.json counts how many of those tables have contents
found nowhere else in the section.

The filled bytes are compared raw (`relocations: null`), so the catalogue counts them as equal
non-relocation bytes. summary.json gives their total per section, and records.tsv lists every
field with its referent and compiled value. Adjacent records of one section with the same owner
(component and dependency of the function's .text window) form one window.

  register.py              build the packet files and the two shards from the extracted records
  register.py --check      recompute the shards and every filled field from the committed files
  register.py --refresh-owners
                           take the owners again from the registered .text windows

Owners are a copy taken at registration. Other packets move .text windows between owners, so a
copy can lag: --check reports stale owners and passes. It fails on any change to a window's bytes,
extent, filled fields or link-byte accounting, and when a function's .text window is gone or has
another extent.
"""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

EXTRACT = ROOT / 'work/unwind-data/extract'
PACKET = 'research/work-items/' + HERE.name
SHARDS = {'.eh_frame': 'research/data-windows/unwind-eh-frame.json',
          '.gcc_except_table': 'research/data-windows/unwind-gcc-except-table.json'}
SOURCES = {'.eh_frame': 'fde.bin', '.gcc_except_table': 'lsda.bin'}
TAGS = {'.eh_frame': 'fde', '.gcc_except_table': 'lsda'}
# Only FDEs are registered for now. The exception tables are kept and checked, but one window per run of
# tables would grow the registry and the catalogue by more than a fifth (README, "Next").
REGISTERED = ('.eh_frame',)
PC32 = 2
HEADER = 'section\taddress\tbytes\tfunction\tcomponent\tdependency\tfields'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    """A registry file; one missing from a sparse checkout is read from Git."""
    if (ROOT / path).is_file():
        return (ROOT / path).read_bytes()
    return subprocess.run(['git', '-C', str(ROOT), 'show', f'HEAD:{path}'], capture_output=True, check=True).stdout


def other_data_windows():
    """Sorted [start, end) of the node115 data windows that other packets registered."""
    out = []
    for name in ('research/byte-windows.json', 'research/data-windows.json'):
        index = json.loads(read(name))
        docs = [index] + [json.loads(read(shard)) for shard in index.get('shards', []) if shard not in SHARDS.values()]
        out += [(w['address'], w['address'] + w['size']) for d in docs for w in d.get('data_windows') or []
                if w.get('target') == 'node115']
    out.sort()
    starts, reach, top = [a for a, _ in out], [], 0
    for _, b in out:
        top = max(top, b)
        reach.append(top)
    return starts, reach


def overlaps(intervals, start, end):
    """Whether [start, end) meets a window: the furthest end of those starting before end lies past start."""
    starts, reach = intervals
    i = bisect.bisect_left(starts, end)
    return i > 0 and reach[i - 1] > start


def text_windows():
    """Registered .text windows of node115: start -> (end, component, dependency).

    Shards missing from a sparse checkout are read from Git; load_registry() reads the same files.
    """
    index = json.loads(read('research/byte-windows.json'))
    rows = list(index.get('windows', []))
    for shard in index.get('shards', []):
        rows += json.loads(read(shard))['windows']
    rows = [w for w in rows if w['target'] == 'node115']
    return {w['start']: (w['end'], w['component'], w.get('dependency')) for w in rows}


class Layout:
    """Addresses of the node that the filled fields refer to."""

    def __init__(self, target):
        self.target = target
        self.slots = defaultdict(set)
        for slot, name in target.slots.items():
            self.slots[unwind.plain(name)].add(slot)
        self.cies = {}
        for va, cie in target.cies.items():
            blob, _ = unwind.blank_personality(target._record_bytes(va), cie['augmentation'])
            slot = cie['personality_slot']
            self.cies[va] = (blob, unwind.plain(target.slots[slot]) if slot else None)

    def slot(self, name):
        found = self.slots.get(unwind.plain(name.removeprefix('DW.ref.')), set())
        return next(iter(found)) if len(found) == 1 else None

    def bytes(self, section, va, size):
        s = self.target.secs[section]
        unwind.require(s['address'] <= va and va + size <= s['address'] + s['size'], f'{va:#x} outside {section}')
        at = s['offset'] + va - s['address']
        return self.target.data[at:at + size]


def put(blob, at, value):
    struct.pack_into('<i', blob, at, value)


def fill_fde(compiled, fde_va, start, cie_va, lsda_va):
    """The FDE with CIE pointer, pc_begin and LSDA pointer computed for its place."""
    blob = bytearray(compiled)
    put(blob, 4, fde_va + 4 - cie_va)
    put(blob, 8, start - (fde_va + 8))
    if lsda_va is not None:
        put(blob, 17, lsda_va - (fde_va + 17))
    return bytes(blob)


def fill_lsda(compiled, lsda_va, entries):
    """The table with each type entry (offset, slot) computed for its place."""
    blob = bytearray(compiled)
    for at, slot in entries:
        put(blob, at, slot - (lsda_va + at))
    return bytes(blob)


def rust_table(blob):
    """A table with the end of its section: rustc fills every table up to a multiple of four bytes."""
    return blob + bytes(-len(blob) % 4)


def from_object(row, layout):
    """One extracted record: (fde fields, lsda fields) for records.tsv, or a reason to leave it out."""
    target, start = layout.target, row['start']
    node = target.fdes[start]
    fde = bytes.fromhex(row['fde'])
    cie = bytes.fromhex(row['cie'])
    augmentation = unwind.parse_cie(cie, 0, 8, len(cie), 0, 0)['augmentation']
    blank, field = unwind.blank_personality(cie, augmentation)
    personality = None
    if field is not None:
        rel = [r for r in row['cie_relocations'] if r[0] == field]
        if len(rel) != 1:
            return 'CIE personality relocation'
        personality = unwind.plain(rel[0][2])
    match = [va for va, (b, p) in layout.cies.items() if b == blank and p == personality]
    if len(match) != 1:
        return 'no unique node CIE with this content'
    relocs = {r[0]: r for r in row['fde_relocations']}
    if set(relocs) - {8, 17} or 8 not in relocs or any(r[1] != PC32 for r in relocs.values()):
        return 'unexpected FDE relocations'
    if any(fde[at:at + 4] != bytes(4) for at in relocs):
        return 'relocated FDE field is not zero'
    if struct.unpack_from('<I', fde, 0)[0] != len(fde) - 4:
        return 'FDE length'
    if (17 in relocs) != (node['lsda'] is not None) or (17 in relocs) != (row['lsda'] is not None):
        return 'exception table on one side only'
    lsda, entries = None, []
    if row['lsda'] is not None:
        lsda = bytes.fromhex(row['lsda'])
        for at, kind, name, add in row['lsda_relocations']:
            slot = layout.slot(name)
            if kind != PC32 or add != 0 or slot is None or lsda[at:at + 4] != bytes(4):
                return 'type entry without a unique DW.ref slot'
            entries.append((at, slot))
        if personality == 'rust_eh_personality':
            lsda = rust_table(lsda)
    return dict(fde=fde, cie_va=match[0], cie_pointer=struct.unpack_from('<i', fde, 4)[0], lsda=lsda, entries=entries)


def lines_for(start, made, owner, layout):
    """records.tsv lines of one function, with the filled bytes; None if they differ from the node."""
    node = layout.target.fdes[start]
    fde = fill_fde(made['fde'], node['fde'], start, made['cie_va'], node['lsda'])
    if fde != layout.bytes('.eh_frame', node['fde'], len(fde)):
        return 'FDE differs after filling'
    fields = [f'4:cie-pointer:{made["cie_va"]:x}:{made["cie_pointer"]}', f'8:pc-begin:{start:x}:0']
    out = [('.eh_frame', node['fde'], fde, fields)]
    if made['lsda'] is not None:
        fields.append(f'17:lsda-pointer:{node["lsda"]:x}:0')
        lsda = fill_lsda(made['lsda'], node['lsda'], made['entries'])
        if lsda != layout.bytes('.gcc_except_table', node['lsda'], len(lsda)):
            return 'table differs after filling'
        out.append(('.gcc_except_table', node['lsda'], lsda, [f'{at}:type-entry:{slot:x}:0' for at, slot in made['entries']]))
    return [(s, va, blob, start, owner, f) for s, va, blob, f in out]


def collect(layout, windows):
    """Records of every usable extracted function, and the reasons for the others."""
    rows, skipped, seen = [], Counter(), set()
    others = other_data_windows()
    for path in sorted(EXTRACT.glob('*.json')):
        for row in json.loads(path.read_text(encoding="utf-8"))['records']:
            start = row['start']
            if start in seen:
                continue
            seen.add(start)
            text = windows.get(start)
            if not text or text[0] != layout.target.fdes[start]['end']:
                skipped['function no longer registered with this extent'] += 1
                continue
            made = from_object(row, layout)
            made = made if isinstance(made, str) else lines_for(start, made, text[1:], layout)
            if isinstance(made, str):
                skipped[made] += 1
                continue
            if any(overlaps(others, va, va + len(blob)) for _, va, blob, *_ in made):
                skipped['another packet registered these bytes'] += 1
                continue
            rows += made
    return sorted(rows, key=lambda r: (r[0], r[1])), skipped


def merge(rows):
    """Adjacent records of one section and owner, without a gap, become one window."""
    out = []
    for section, va, blob, start, owner, _ in rows:
        last = out[-1] if out else None
        if last and last['section'] == section and last['owner'] == owner and last['end'] == va:
            last['blob'] += blob
            last['end'] += len(blob)
            last['count'] += 1
        else:
            out.append(dict(section=section, va=va, end=va + len(blob), blob=bytearray(blob), owner=owner,
                            count=1, first=start))
    return out


def outputs(layout, rows, skipped):
    """Packet files and shard documents for these records."""
    merged = merge(rows)
    files, shards = {}, {}
    for section, shard in SHARDS.items():
        blob, entries = bytearray(), []
        for w in (m for m in merged if m['section'] == section):
            if section not in REGISTERED:
                blob += w['blob']
                continue
            component, dependency = w['owner']
            size = w['end'] - w['va']
            kind = 'FDEs' if section == '.eh_frame' else 'exception tables'
            entries.append(dict(
                id=f'node115-unwind-{TAGS[section]}-{w["va"]:x}', target='node115', component=component,
                **({'dependency': dependency} if dependency else {}), section=section, address=w['va'], size=size,
                target_body_sha256=sha(layout.bytes(section, w['va'], size)),
                source_kind='Rebuilt unwind records, link fields computed',
                label=f'{w["count"]} {kind} from function {w["first"]:#x}',
                boundary_basis='Adjacent rebuilt records of one owner', evidence=f'{PACKET}/records.tsv',
                relocations=None,
                source=dict(path=f'{PACKET}/{SOURCES[section]}', encoding='binary', offset=len(blob), length=size,
                            body_sha256=sha(bytes(w['blob'])))))
            blob += w['blob']
        files[SOURCES[section]] = bytes(blob)
        if section in REGISTERED:
            shards[shard] = dict(schema_version=1, windows=[], data_windows=entries)
    lines = [HEADER] + [f'{s}\t{va:x}\t{len(blob)}\t{start:x}\t{owner[0]}\t{owner[1] or "-"}\t{" ".join(fields)}'
                        for s, va, blob, start, owner, fields in rows]
    files['records.tsv'] = ('\n'.join(lines) + '\n').encode()
    summary = dict(target_sha256=unwind.SHA256, left_out=dict(sorted(skipped.items())), sections={})
    contents = Counter(blob for s, _, blob, *_ in rows if s == '.gcc_except_table')
    section_blobs = {s: layout.bytes(s, layout.target.secs[s]['address'], layout.target.secs[s]['size']) for s in SHARDS}
    for section in SHARDS:
        mine = [r for r in rows if r[0] == section]
        filled = 4 * sum(len(r[5]) for r in mine)
        total = sum(len(r[2]) for r in mine)
        summary['sections'][section] = dict(
            section_bytes=len(section_blobs[section]), registered=section in REGISTERED, records=len(mine),
            windows=sum(m['section'] == section for m in merged) if section in REGISTERED else 0,
            windows_if_registered=sum(m['section'] == section for m in merged), bytes=total,
            filled_link_field_bytes=filled, compiled_bytes=total - filled,
            owners={k: v for k, v in Counter(f'{r[4][0]}/{r[4][1] or "-"}' for r in mine).most_common()})
    summary['sections']['.gcc_except_table']['tables_found_once_in_the_section'] = sum(
        1 for blob in contents if section_blobs['.gcc_except_table'].count(blob) == 1)
    files['summary.json'] = (json.dumps(summary, indent=1) + '\n').encode()
    return files, shards


def committed(layout, windows, refresh=False):
    """Read records.tsv and the sources back; recompute every filled field from the addresses.

    Returns the records and how many of them have an owner that the registry no longer gives their
    function. With refresh, those records take the registry's owner.
    """
    sources = {s: (HERE / n).read_bytes() for s, n in SOURCES.items()}
    rows, cursor, stale = [], {s: 0 for s in SHARDS}, 0
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        section, va, size, start, component, dependency, fields = line.split('\t')
        va, size, start = int(va, 16), int(size), int(start, 16)
        at = cursor[section]
        blob = sources[section][at:at + size]
        cursor[section] = at + size
        owner = (component, None if dependency == '-' else dependency)
        text = windows.get(start)
        unwind.require(text is not None and text[0] == layout.target.fdes[start]['end'],
                       f'{start:#x}: function window is gone or has another extent')
        if text[1:] != owner:
            stale += 1
            if refresh:
                owner = text[1:]
        parsed = [f.split(':') for f in fields.split(' ') if f]
        node = layout.target.fdes[start]
        compiled = bytearray(blob)
        for offset, kind, referent, value in parsed:
            put(compiled, int(offset), int(value))
        if section == '.eh_frame':
            unwind.require(va == node['fde'] and [p[1] for p in parsed][:2] == ['cie-pointer', 'pc-begin']
                           and int(parsed[1][2], 16) == start, f'{va:#x}: FDE fields')
            cie_va = int(parsed[0][2], 16)
            unwind.require(cie_va in layout.cies, f'{va:#x}: CIE')
            again = fill_fde(compiled, va, start, cie_va, node['lsda'])
        else:
            unwind.require(va == node['lsda'], f'{va:#x}: table address')
            entries = [(int(p[0]), int(p[2], 16)) for p in parsed]
            unwind.require(all(p[1] == 'type-entry' for p in parsed), f'{va:#x}: table fields')
            again = fill_lsda(compiled, va, entries)
        unwind.require(again == blob == layout.bytes(section, va, size), f'{va:#x}: filled bytes')
        rows.append((section, va, blob, start, owner, [':'.join(p) for p in parsed]))
    return rows, stale


def write(files, shards):
    for name, blob in files.items():
        (HERE / name).write_bytes(blob)
    for path, doc in shards.items():
        (ROOT / path).write_text(compact(doc), encoding="utf-8")
    (ROOT / 'research/data-windows.json').write_text(json.dumps(index(), indent=2) + '\n', encoding="utf-8")


def compact(doc):
    """One window per line: the shards stay small and still diff by window."""
    rows = ',\n'.join(json.dumps(w, separators=(',', ':')) for w in doc['data_windows'])
    return '{"schema_version":1,"windows":[],"data_windows":[\n' + rows + '\n]}\n'


def index():
    """research/data-windows.json with the two shards listed and their sources pinned."""
    path = ROOT / 'research/data-windows.json'
    doc = json.loads(path.read_text(encoding="utf-8"))
    for section in REGISTERED:
        if SHARDS[section] not in doc['shards']:
            doc['shards'].append(SHARDS[section])
    for name in ('records.tsv', *(SOURCES[s] for s in REGISTERED)):
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--refresh-owners', action='store_true')
    args = ap.parse_args()
    layout, windows = Layout(unwind.load_target()), text_windows()
    if args.refresh_owners:
        rows, stale = committed(layout, windows, refresh=True)
        skipped = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))['left_out']
        write(*outputs(layout, rows, Counter(skipped)))
        print(f'{stale} records took a new owner')
    elif args.check:
        rows, stale = committed(layout, windows)
        skipped = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))['left_out']
        files, shards = outputs(layout, rows, Counter(skipped))
        for name, blob in files.items():
            unwind.require((HERE / name).read_bytes() == blob, f'{name} differs')
        for path, doc in shards.items():
            unwind.require(json.loads((ROOT / path).read_text(encoding="utf-8")) == doc, f'{path} differs')
        doc = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
        unwind.require(all(SHARDS[s] in doc['shards'] for s in REGISTERED), 'shards not listed')
        for name in ('records.tsv', *(SOURCES[s] for s in REGISTERED)):
            unwind.require(doc['evidence_sha256'].get(f'{PACKET}/{name}') == sha((HERE / name).read_bytes()), f'{name} pin')
        print(f'{len(rows)} records recomputed from the committed files; shards and pins reproduce')
        if stale:
            print(f'{stale} records have an owner that the registry no longer gives their function (a copy taken at '
                  f'registration); refresh with: python3 {PACKET}/register.py --refresh-owners')
    else:
        rows, skipped = collect(layout, windows)
        write(*outputs(layout, rows, skipped))
    print((HERE / 'summary.json').read_text(encoding="utf-8"))


if __name__ == '__main__':
    main()
