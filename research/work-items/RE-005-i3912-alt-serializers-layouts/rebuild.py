"""RE-005 / #3912: the RE-010 Action serializer crate under other source layouts.

RE-010 compiles one layout of its crate. rustc builds codegen units from modules and merges them by size,
which decides what LLVM inlines and how it passes arguments. This packet compiles the same RE-010 source
with Token declared in another module (layouts.py) and with other codegen-unit limits, each through its
own fixed checkout path, and runs RE-010 search() unchanged (bytes outside relocations, string literals,
jump tables, accepted callers). It keeps the functions no other packet registers, plus the accepted callers
that establish them. Copies that fail the RE-010 callee audit (rule h) are stored but not registered.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles every layout and requires the stored records.
--build DIR --write stores the records chosen against the current registry.
--register adds the windows of the stored records to research/byte-windows.json.
--only NAME restricts --build to one layout and only reports (for trying a layout).
"""
import argparse
import bisect
import importlib.util
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
_spec = importlib.util.spec_from_file_location(
    're010_rebuild', ROOT / 'research/work-items/RE-010-alt-action-serializers/rebuild.py')
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)
sys.path.insert(0, str(HERE))
import layouts  # noqa: E402

require = R.require
REGISTRY = ROOT / 'research/byte-windows.json'
DOLLAR = chr(36)
LAYOUTS = json.loads((HERE / 'layouts.json').read_text(encoding="utf-8"))['layouts']


def fixed_path(layout):
    return Path('/tmp/node115-re005-aw-layout-' + layout['name'])


def build(directory, layout):
    tree = layouts.make_tree(ROOT, (directory / ('tree-' + layout['name'])).resolve(), layout['place'])
    link = fixed_path(layout)
    link.symlink_to(tree)
    R.FIXED = link
    try:
        return R.build(directory / ('out-' + layout['name']), layout['features'], layout['units'])
    finally:
        link.unlink()
        shutil.rmtree(directory / ('out-' + layout['name']), ignore_errors=True)


def layout_candidate(active):
    # A later placement may retain our compiler record behind the linked section.
    w = active
    while isinstance(w, dict):
        if w.get('source', {}).get('path') == REL + '/bodies.bin':
            require(all(w[k] == active[k] for k in ('id', 'component', 'target', 'start', 'end', 'target_body_sha256')),
                    'different target behind placement')
            return w
        w = w.get('prior_candidate')
    return None


def taken_spans():
    return sorted((w['start'], w['end']) for w in R.load_registry(ROOT)['windows']
                  if w['target'] == 'node115' and layout_candidate(w) is None)


def overlaps(spans, start, end):
    at = bisect.bisect_left(spans, (end,))
    return any(e > start for _, e in spans[max(0, at - 4):at])


def select(image, accepted, spans):
    """New functions and the accepted callers that establish them."""
    new = sorted(s for s in accepted if not overlaps(spans, s, image.ends[s])
                 and not accepted[s][0][0].startswith(R.VENDORED))
    keep, queue = set(new), list(new)
    while queue:
        basis = accepted[queue.pop()][1]
        if isinstance(basis, int) and basis not in keep:
            keep.add(basis)
            queue.append(basis)
    return new, keep


def type_name(symbol):
    return symbol.split(DOLLAR + 'GT' + DOLLAR)[0].split('..')[-1]


def describe(layout):
    return '%s, %d units%s' % (layout['place'], layout['units'], ', ' + layout['features'] if layout['features'] else '')


def window(record, image, index, called, again, other):
    start, basis = record['start'], record['basis']
    own = R.own(record['symbol'])
    attributed = own or start in called
    evidence = REL + '/comparison.json'
    why = R.BASIS[basis] if isinstance(basis, str) else 'called from matched caller %#x' % basis
    what = ('action-wire Serialize for %s' % type_name(record['symbol']) if own else
            'Serializer generic instantiated for an Action payload (%s)' % record['symbol'] if attributed else
            'serde/rmp-serde generic instance, caller not established (%s)' % record['symbol'])
    extra = {} if own else {'dependency': 'vendored-crates'}
    kind = 'first-party clean-room rebuild' if own else 'published-crate rebuild'
    if start in again:
        kind += ' (reused for an additional target copy of the same compiled body)'
    if start in other:
        what += ' (same compiled body as a lower copy, but some callees differ: another serializer)'
    return dict(id='node115-fp-i3912-alt-layout-%x' % start,
                label=what + ' (RE-010 harness, Token in %s)' % record['layout'],
                component='action-wire' if attributed else 'foundation', **extra, target='node115',
                start=start, end=record['end'], target_body_sha256=R.digest(image.body(start)),
                source=dict(path=REL + '/bodies.bin', encoding='binary', offset=record['source_offset'],
                            body_sha256=record['source_body_sha256']),
                source_kind=kind, boundary_basis='Complete #115 .text FDE; ' + why,
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))


def register(image, document):
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    ids = {w['id'] for w in R.load_registry(ROOT)['windows']}
    spans, added = taken_spans(), []
    called, again = R.action_called(image, document['records']), R.reused(document['records'])
    withdrawn, other = R.reuse_withdrawn(document['records'])
    for index, record in enumerate(document['records']):
        if record['start'] not in document['registered']:
            continue
        require(record['start'] not in withdrawn, '%x fails the callee audit (rule h)' % record['start'])
        w = window(record, image, index, called, again, other)
        require(not overlaps(spans, w['start'], w['end']), '%x overlaps another window' % w['start'])
        if w['id'] not in ids:
            registry['windows'].append(w)
            added.append(w)
    for name in ('comparison.json', 'bodies.bin'):
        registry['evidence_sha256'][REL + '/' + name] = R.digest((HERE / name).read_bytes())
    REGISTRY.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return len(added), sum(w['end'] - w['start'] for w in added)


def collect(image, directory, chosen):
    """Accepted functions of every layout in order; the first layout that has a function keeps it."""
    merged, origin, spans, new_all = {}, {}, taken_spans(), []
    for layout in chosen:
        accepted = R.search(image, build(directory, layout))
        new, keep = select(image, accepted, spans)
        fresh = [s for s in new if s not in merged]
        print('layout', layout['name'], describe(layout), 'accepted', len(accepted), 'unregistered', len(new),
              'first here', len(fresh), sum(image.ends[s] - s for s in fresh), flush=True)
        for s in sorted(keep):
            if s not in merged:
                merged[s], origin[s] = accepted[s], describe(layout)
        new_all += fresh
    return merged, origin, sorted(set(new_all))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--only', metavar='NAME')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    path, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        require(not args.build.exists() or not any(args.build.iterdir()), 'DIR must be new or empty')
        args.build.mkdir(parents=True, exist_ok=True)
        chosen = [x for x in LAYOUTS if not args.only or x['name'] == args.only]
        merged, origin, new = collect(image, args.build, chosen)
        if args.only:
            for s in new:
                print('  %#x %d %s' % (s, image.ends[s] - s, type_name(merged[s][0][0])))
            return
        found, data = R.records(image, merged, b'')
        for record in found:
            record['layout'] = origin[record['start']]
        withdrawn, _ = R.reuse_withdrawn(found)
        print('callee audit (rule h) leaves out', len(withdrawn & set(new)), 'copies:',
              ' '.join('%#x' % s for s in sorted(withdrawn & set(new))), flush=True)
        new = [s for s in new if s not in withdrawn]
        if args.write:
            document = dict(target_sha256=R.SHA, layouts=LAYOUTS, registered=new, records=found)
            path.write_text(json.dumps(document, separators=(',', ':')) + chr(10), encoding="utf-8")
            bodies.write_bytes(data)
        else:
            stored = json.loads(path.read_text(encoding="utf-8"))
            require(found == stored['records'] and data == bodies.read_bytes(), 'build differs from stored result')
            print('build reproduces', len(found), 'stored records')
    document = json.loads(path.read_text(encoding="utf-8"))
    total = R.measure(image, document['records'], bodies.read_bytes())
    new = [r for r in document['records'] if r['start'] in document['registered']]
    total.update(registered_functions=len(new), registered_bytes=sum(r['end'] - r['start'] for r in new))
    print(json.dumps(total))
    data = bodies.read_bytes()
    for r in new:
        basis = r['basis'] if isinstance(r['basis'], str) else 'caller %#x' % r['basis']
        size = r['end'] - r['start']
        body = data[r['source_offset']:r['source_offset'] + size]
        equal = sum(a == b for a, b in zip(body, image.body(r['start'])))
        print('%#x %d equal-in-place %d %s [%s] %s' % (r['start'], size, equal, basis, r['layout'], R.short(r['symbol'])[-70:]))
    if args.register:
        print('registered functions, bytes:', *register(image, document))


if __name__ == '__main__':
    main()
