#!/usr/bin/env python3
"""Register the compiled .data.rel.ro and .data input sections that capture.py kept as node #115 data windows.

    register.py [--write]     # reads work/RE-002-node115-data-object-windows/*.pickle

Every section is checked again here, without compare.py:
- its compiled bytes equal the node bytes at its node address, without mask (an R_X86_64_64 field of a relocatable
  object holds zero, and the node's R_X86_64_RELATIVE words hold zero in the file);
- its relocations are all R_X86_64_64, and their offsets are exactly the node .rela.dyn slots inside the extent,
  each R_X86_64_RELATIVE; a section with any other relocation, or with only pointer slots, is left out;
- a string slot's compiled text is the text at the node addend.
Sections that overlap a data window of another packet, or that overlap each other, are left out and counted.
The component is the one of the lowest registered code window through which compare.py reached the section; a
section reached only from functions without a registered window is left out. The dependency comes from what
the section holds (Location path, string slot, slot function symbol) and else from the compiled crate.
"""
import collections
import hashlib
import json
import os
from pathlib import Path
import pickle
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import scan  # noqa: E402

INDEX = 'research/data-windows.json'
SHARD = 'research/data-windows/node115-data-object-windows.json'
SOURCE = (HERE / 'sections.bin').relative_to(ROOT).as_posix()
REPORT = (HERE / 'records.json').relative_to(ROOT).as_posix()
CAPTURES = Path(os.environ.get('DOBJW_CAPTURES', ROOT / 'work/RE-002-node115-data-object-windows'))
PREFIX = 'node115-dobjw-'
HL = '/home/ubuntu/hl/code_Mainnet/'
STD = re.compile(r'^/rustc/[0-9a-f]{40}/library/(core|alloc|std)/')
SYMBOL_STD = re.compile(r'^_ZN(?:\d+_\$LT\$)?(4core|5alloc|3std)')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise SystemExit('register.py: ' + message)


def vendor_tag(path):
    name = path[len(HL):].split('/')[1] if path.startswith(HL + 'z_vendor/') else path.split('/')[1]
    for tag in ('mio', 'socket2'):
        if re.fullmatch(tag + r'(-[\d.]+)?', name):
            return tag
    return 'vendored-crates'


def symbol_crate(name):
    """Crate that a legacy-mangled Rust symbol names first: the self type of an impl, else its trait."""
    m = re.match(r'_ZN(\d+)', name or '')
    if not m:
        return None
    part = name[m.end():m.end() + int(m[1])]
    if not part.startswith('_$LT$'):
        return part
    inner = part[5:]
    if inner.startswith('core..ptr..drop_in_place'):
        return None
    pointer = r'(?:\$RF\$|\*const\$u20\$|\*mut\$u20\$|mut\$u20\$|\$u5b\$)*'
    concrete = re.match(pointer + r'([A-Za-z_][A-Za-z0-9_]*)\.\.', inner)
    if concrete:
        return concrete[1]
    trait = re.search(r'\$u20\$as\$u20\$([A-Za-z_][A-Za-z0-9_]*)\.\.', inner)
    return trait[1] if trait else None


def drop_crate(name):
    m = re.search(r'drop_in_place\$LT\$(?:\$RF\$|\$u5b\$|_\$LT\$)*([A-Za-z_][A-Za-z0-9_]*)\.\.', name or '')
    return m[1] if m else None


def crate_tag(crate, vendored):
    if crate in ('core', 'alloc', 'std'):
        return 'rust-' + crate
    if crate and {crate, crate.replace('_', '-')} & vendored:
        return vendor_tag('z_vendor/' + crate)
    return None


def origin(slots, consumer, vendored):
    """Dependency tag: a std or z_vendor path in the section, else the crate of a method or drop slot,
    else the tag of the consumer window (None: first-party)."""
    for s in slots:
        text = s['text']
        if text is None:
            continue
        m = STD.match(text)
        if m:
            return 'rust-' + m[1]
        if text.startswith(HL + 'z_vendor/') or text.startswith('z_forks/'):
            return vendor_tag(text)
    functions = [s for s in slots if s['kind'] == 'function']
    for s in [s for s in functions if s['offset'] >= 24] + [s for s in functions if s['offset'] < 24]:
        crate = drop_crate(s['name']) or symbol_crate(s['name'])
        tag = crate_tag(crate, vendored)
        if tag:
            return tag
    return consumer


def node_text(node, body, slot):
    """For a (pointer, length) pair: the text at the node addend, used for labels and attribution only.

    compare.py already required the compiled target section to equal the node bytes there."""
    at = slot['offset']
    if at + 16 > len(body):
        return None
    length = struct.unpack_from('<Q', body, at + 8)[0]
    if not 0 < length <= 4096:
        return None
    try:
        text = node.read(slot['addend'], length).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    return text if text.isprintable() else None


def describe(slots, body):
    if len(body) == 24 and len(slots) == 1 and slots[0]['offset'] == 0 and slots[0]['text'] is not None:
        length, line, column = struct.unpack_from('<QII', body, 8)
        text = slots[0]['text']
        if length == len(text) and text.endswith('.rs'):
            short = text.split('/library/')[-1] if text.startswith('/rustc/') else text.split('code_Mainnet/')[-1]
            return f'Location {short}:{line}:{column}'
    if slots and all(s['text'] is not None for s in slots):
        return 'str record ' + json.dumps(slots[0]['text'][:60])
    if slots and all(s['kind'] == 'function' and s['offset'] not in (8, 16) for s in slots) and len(body) >= 24:
        named = [s for s in slots if s['offset'] >= 24][:1] or slots[:1]
        return f"vtable [+{named[0]['offset']} {named[0]['name'][:60] or '(local function)'}]"
    return f'data object, {len(slots)} pointer slots'


def read_json(path):
    """A registry file from the checkout, else from HEAD (a sparse checkout leaves other packets off disk)."""
    if (ROOT / path).is_file():
        return json.loads((ROOT / path).read_bytes())
    import subprocess
    shown = subprocess.run(['git', 'show', f'HEAD:{path}'], cwd=ROOT, capture_output=True)
    require(shown.returncode == 0, 'registry file missing from disk and HEAD: ' + path)
    return json.loads(shown.stdout)


def taken_elsewhere():
    index = read_json(INDEX)
    out = []
    for path in [INDEX] + [p for p in index['shards'] if p != SHARD]:
        doc = read_json(path)
        for w in doc.get('data_windows', []) if isinstance(doc, dict) else []:
            if w.get('target') == 'node115':
                out.append((w['address'], w['address'] + w['size']))
    return sorted(out)


def code_windows():
    index = read_json('research/byte-windows.json')
    windows = list(index.get('windows', []))
    for path in index['shards']:
        windows.extend(read_json(path).get('windows', []))
    rows = sorted((w['start'], w['end'], w['id'], w['component'], w.get('dependency'))
                  for w in windows if w.get('target') == 'node115')
    return rows, [r[0] for r in rows]


def collect():
    sections, builds = {}, []
    for path in sorted(CAPTURES.glob('*.pickle')):
        doc = pickle.loads(path.read_bytes())
        builds.append(doc['tag'])
        for (va, size), row in doc['sections'].items():
            old = sections.get((va, size))
            if old is None:
                sections[(va, size)] = dict(row, build=doc['tag'], consumers=set(row['consumers']))
            else:
                require(old['body'] == row['body'], f'builds disagree at {va:#x}')
                old['consumers'] |= row['consumers']
    return sections, builds


def main(write):
    import bisect
    node = scan.Node()
    rel = node.relocations()
    vendored = {re.sub(r'-[\d.]+(\+.*)?$', '', d) for d in
                re.findall(rb'z_vendor/([\w.+-]+)/', scan.NODE.read_bytes()) for d in [d.decode()]}
    sections, builds = collect()
    windows, starts = code_windows()
    taken = taken_elsewhere()
    tstarts = [a for a, _ in taken]
    skip = collections.Counter()
    skipped_bytes = collections.Counter()
    accepted = []
    for (va, size), row in sorted(sections.items()):
        body = row['body']
        reason = None
        slots = [dict(offset=o, kind=k2, name=n, text=t.decode('latin-1') if t is not None else None)
                 for o, kind, add, k2, n, t in row['relocations']]
        checked = [s for s in slots if s['text'] is not None]
        kinds = {r[1] for r in row['relocations']}
        inside = {a - va for a in rel if va <= a < va + size}
        i = bisect.bisect_left(tstarts, va + size) - 1
        if len(body) != size or node.read(va, size) != body:
            reason = 'bytes differ'
        elif kinds - {1}:
            reason = 'relocation other than R_X86_64_64'
        elif inside != {s['offset'] for s in slots}:
            reason = 'slot set differs'
        elif any(rel[va + s['offset']][0] != 8 for s in slots):
            reason = 'slot not R_X86_64_RELATIVE'
        elif any(node.read(rel[va + s['offset']][2], len(s['text'].encode('latin-1')))
                 != s['text'].encode('latin-1') for s in checked):
            reason = 'string slot text differs'
        elif 8 * len(slots) >= size:
            reason = 'only pointer slots'
        elif any(a < va + size and va < b for a, b in taken[max(0, i - 4):i + 1]):
            reason = 'registered by another packet'
        else:
            owners = []
            for c in sorted(row['consumers']):
                j = bisect.bisect_right(starts, c) - 1
                if j >= 0 and windows[j][0] <= c < windows[j][1]:
                    owners.append(windows[j])
            if not owners:
                reason = 'no registered consumer window'
        if reason:
            skip[reason] += 1
            skipped_bytes[reason] += size
            continue
        for s in slots:
            s['addend'] = rel[va + s['offset']][2]
            if s['text'] is None and s['kind'] == 'data':
                s['text'] = node_text(node, body, s)
        accepted.append((va, size, row, slots, owners[0]))
    # sections that overlap each other (two builds placed different sections there) are left out
    clash = set()
    for (a, n, *_), (b, m, *_) in zip(accepted, accepted[1:]):
        if b < a + n:
            clash |= {a, b}
    for va, size, *_ in accepted:
        if va in clash:
            skip['overlaps another captured section'] += 1
            skipped_bytes['overlaps another captured section'] += size
    accepted = [x for x in accepted if x[0] not in clash]
    records, rows, data = [], [], bytearray()
    for va, size, row, slots, owner in accepted:
        dependency = origin(slots, owner[4], vendored)
        record = dict(start=va, end=va + size, size=size, source_offset=len(data),
                      source_body_sha256=digest(row['body']), build=row['build'],
                      object=Path(row['object']).name, section=row['section'], consumer_window=owner[2],
                      component=owner[3], dependency=dependency,
                      slots=[dict(offset=s['offset'], addend=s['addend'], kind=s['kind'], name=s['name'],
                                  **({'text': s['text'][:200]} if s['text'] is not None else {})) for s in slots],
                      relocations=[dict(offset=s['offset'], width=8, kind=8, addend=s['addend']) for s in slots])
        w = dict(id=f'{PREFIX}{va:x}', target='node115', component=owner[3],
                 label=f"{describe(slots, row['body'])} ({row['section'][:40]})",
                 section=node.section(va), address=va, size=size, target_body_sha256=digest(row['body']),
                 source=dict(path=SOURCE, encoding='binary', offset=len(data), length=size,
                             body_sha256=digest(row['body'])),
                 source_kind='rustc 1.95.0 data input section of a harness rebuild (RE-002-node115-data-locations '
                             'rebuild.py); slot addends are the node .rela.dyn values, each slot target checked '
                             'by ../RE-002-node115-data-objects/compare.py',
                 boundary_basis='Complete relocatable input section that compare.py placed at this node address '
                                'from a compiled function equal to the node outside relocation fields',
                 evidence=REPORT, relocations=dict(path=REPORT, pointer=['records', len(records), 'relocations']))
        if dependency:
            w['dependency'] = dependency
        records.append(record)
        rows.append(w)
        data.extend(row['body'])
    by = lambda key: dict(sorted(collections.Counter(r[key] or '-' for r in records).items()))
    by_bytes = lambda key: {k: sum(r['size'] for r in records if (r[key] or '-') == k) for k in by(key)}
    stats = dict(sections=len(records), bytes=len(data), slots=sum(len(r['slots']) for r in records),
                 section_bytes={s: sum(r['size'] for r in records if node.section(r['start']) == s)
                                for s in ('.data.rel.ro', '.data')},
                 components=by('component'), dependencies=by('dependency'), dependency_bytes=by_bytes('dependency'),
                 captured=len(sections), left_out=dict(skip), left_out_bytes=dict(skipped_bytes))
    print('node #115', scan.SHA256, 'builds', len(builds))
    print(json.dumps(stats, sort_keys=True), digest(bytes(data)))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=builds, metrics=stats, records=records),
                         indent=1) + '\n').encode()
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    shown = collections.Counter()
    for w, r in zip(rows, records):
        key = (w['component'], w.get('dependency', '-'))
        shown[key] += 1
        if shown[key] <= int(os.environ.get('DOBJW_SAMPLE', '3')):
            print('  sample', *key, hex(w['address']), w['size'], r['object'][:50], w['label'][:110])
    if not write:
        print('dry run: nothing written; run with --write to register and check')
        return
    if write:
        text = (ROOT / INDEX).read_text(encoding="utf-8")
        index = json.loads(text, object_pairs_hook=bp.unique_object)
        require(json.dumps(index, indent=2) + '\n' == text, 'index layout changed; refusing to rewrite it')
        require(index['targets']['node115']['sha256'] == scan.SHA256, 'target')
        (ROOT / SOURCE).write_bytes(bytes(data))
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=1) + '\n', encoding="utf-8")
        index['evidence_sha256'].update({SOURCE: digest(bytes(data)), REPORT: digest(report)})
        if SHARD not in index['shards']:
            index['shards'].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2) + '\n', encoding="utf-8")
    components = json.loads((ROOT / 'research/components.json').read_bytes())['components']
    covered = isolated_check(components)
    require(len(covered) == len(rows) and all(r['raw_equal'] for r in covered), 'catalogue comparison')
    print('byte_progress.load_coverage, this shard alone: all', len(covered), 'windows raw-equal,',
          sum(r['bytes'] for r in covered), 'bytes')
    if not os.environ.get('DOBJW_WHOLE'):
        return
    try:
        whole = [r for r in bp.load_coverage(ROOT, INDEX, components)['data_windows'] if r['evidence'] == REPORT]
        print('byte_progress.load_coverage, whole registry:', len(whole), 'windows,',
              sum(r['raw_equal'] for r in whole), 'raw-equal')
    except ValueError as error:
        print('byte_progress.load_coverage, whole registry: refused:', error)


def isolated_check(components):
    """Run tools/byte_progress.load_coverage on a scratch root holding only this shard and its inputs.

    The files are hard links, so the root check of byte_progress (no path outside the root) still holds."""
    import shutil
    check = CAPTURES / 'check'
    shutil.rmtree(check, ignore_errors=True)
    index = json.loads((ROOT / INDEX).read_bytes())
    paths = ['provenance/artifacts.json', SHARD, SOURCE, REPORT,
             *(t['path'] for t in index['targets'].values())]
    for path in paths:
        (check / path).parent.mkdir(parents=True, exist_ok=True)
        os.link(ROOT / path, check / path)
    small = dict(schema_version=1, targets=index['targets'],
                 evidence_sha256={p: digest((ROOT / p).read_bytes()) for p in (SOURCE, REPORT)},
                 data_windows=[], shards=[SHARD])
    (check / INDEX).write_text(json.dumps(small, indent=2) + '\n', encoding="utf-8")
    try:
        return [r for r in bp.load_coverage(check, INDEX, components)['data_windows'] if r['evidence'] == REPORT]
    finally:
        shutil.rmtree(check, ignore_errors=True)


if __name__ == '__main__':
    main('--write' in sys.argv[1:])
