"""Fill the masked relocation fields of vaults windows of node #115 (issue #3925).

The method is the "placed operands" method of RE-005-node115-serialization-relocation-fields, whose place(), apply() and
control() are used: the field values come from the node, nothing outside a recorded field changes, every
destination must have the kind the relocation type says, and a call whose symbol names exactly one registered window is
a prediction that must hold. Two things are stricter here. A window is only filled if every destination was compared
itself: a function start or GOT function with a registered window, a named dynamic import, _Unwind_Resume in the PLT,
or an address inside a registered data window. And the exact-copy pipeline keeps its rows.

  place.py            rebuild placed.bin and comparison.json and require the committed files; controls
  place.py --select   pin previous.json from the current registry (before the change)
  place.py --write    write placed.bin and comparison.json
  place.py --apply    point the registry rows at placed.bin
The node is read as data and never run.
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    out = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(out)
    return out


base = module('serialization_place', HERE.with_name('RE-005-node115-serialization-relocation-fields') / 'place.py')
audit = module('vaults_closing_audit', HERE.with_name('RE-001-i3925-vaults-closing-audit') / 'audit.py')
base.HERE, base.REL = HERE, HERE.relative_to(ROOT).as_posix()
COPIES = 'RE-001-node115-exact-copy-registration/'


def dump(path, doc, _indent):
    """Write doc in the form the file has now, so that a diff shows the changed rows only."""
    text = path.read_text()
    old = json.loads(text)
    for style in (dict(separators=(',', ':')), dict(indent=1), dict(indent=2), dict()):
        for ascii_ in (True, False):
            for end in ('\n', ''):
                if json.dumps(old, ensure_ascii=ascii_, **style) + end == text:
                    path.write_text(json.dumps(doc, ensure_ascii=ascii_, **style) + end)
                    return
    raise SystemExit(f'{path}: unknown form')


base.dump = dump


def select():
    _, rows = base.registry()
    own = set(audit.load()[2])
    picked, skipped = [], []
    for shard, w in rows:
        if w.get('target') != 'node115' or (w['start'], w['end']) not in own or not w.get('relocations'):
            continue
        if COPIES in w['relocations']['path']:
            skipped.append([hex(w['start']), shard])
            continue
        picked.append({'id': w['id'], 'shard': shard, 'start': hex(w['start']), 'end': hex(w['end']), 'evidence': w.get('evidence'),
                       'source': w['source'], 'relocations': w['relocations'], 'prior_candidate': w.get('prior_candidate')})
    picked.sort(key=lambda r: int(r['start'], 16))
    return {'windows': picked, 'skipped_registered_by_copy_pipeline': sorted(skipped)}


def open_destinations(windows):
    """{start: [destination]} of fields whose destination nothing registered compares."""
    image = audit.Image()
    registry, data, _ = audit.load()
    starts = {s for s, _ in registry}
    target = base.Target()
    out = {}
    for w in windows:
        start, end = int(w['start'], 16), int(w['end'], 16)
        rows = base.ptr(json.loads((ROOT / w['relocations']['path']).read_text()), w['relocations']['pointer'])
        found = audit.operands(image.read(start, end - start), start)
        for r in rows:
            cls, final = audit.reach(image, target.starts, found[r['offset']][2])
            if cls in ('function', 'got-function'):
                ok = int(final, 16) in starts
            elif cls in audit.DATA:
                ok = any(a <= int(final, 16) < b for a, b, _ in data)
            else:
                ok = cls in ('got-import', 'plt')
            if not ok:
                out.setdefault(w['start'], set()).add(final)
    return {k: sorted(v) for k, v in sorted(out.items())}


def main():
    flags = set(sys.argv[1:])
    if flags - {'--select', '--write', '--apply'}:
        raise SystemExit(__doc__)
    if '--select' in flags:
        doc = select()
        doc['left_out_uncompared_destination'] = open_destinations(doc['windows'])
        doc['windows'] = [w for w in doc['windows'] if w['start'] not in doc['left_out_uncompared_destination']]
        (HERE / 'previous.json').write_text(json.dumps(doc, indent=1) + '\n')
    prev = json.loads((HERE / 'previous.json').read_text())
    summary, blob = base.place(prev['windows'])
    if '--write' in flags:
        (HERE / 'placed.bin').write_bytes(blob)
        (HERE / 'comparison.json').write_text(json.dumps(summary, indent=1) + '\n')
    if (HERE / 'placed.bin').read_bytes() != blob or json.loads((HERE / 'comparison.json').read_text()) != json.loads(json.dumps(summary)):
        raise SystemExit('placed.bin or comparison.json differs')
    left = open_destinations(prev['windows'])
    if left:
        raise SystemExit(f'filled windows with an uncompared destination: {left}')
    if '--apply' in flags:
        base.apply(prev['windows'], summary)
    print(json.dumps({k: v for k, v in summary.items() if k != 'rows'}))
    print('refuted, not filled:', ' '.join(o['start'] for o in summary['rows'] if not o['placed']) or 'none')
    print('left out, a destination is not compared:', json.dumps(prev['left_out_uncompared_destination']))
    print('left to the exact-copy pipeline:', ' '.join(s for s, _ in prev['skipped_registered_by_copy_pipeline']))
    if not base.control(prev['windows']):
        raise SystemExit('control accepted: one flipped byte outside the fields')
    print('CONTROL one flipped byte outside the fields: rejected')
    print('PLACE PASS')


if __name__ == '__main__':
    main()
