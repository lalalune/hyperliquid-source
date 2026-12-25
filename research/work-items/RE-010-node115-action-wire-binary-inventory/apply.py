#!/usr/bin/env python3
"""Landing edits outside this packet. Reads every file fresh; running it twice changes nothing more.

research/progress.json: the three function counters and two evidence entries of action-wire, taken from summary.json. No gate.
Two older tests compared progress.json with the registry-derived count of RE-010-node115-action-wire-function-inventory; they now
compare it with this packet. The README of that older packet says so.
"""
import hashlib, json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
NAME = 'RE-010-node115-action-wire-binary-inventory'
OLD = ROOT / 'research/work-items/RE-010-node115-action-wire-function-inventory'
EVIDENCE = ['research/work-items/%s/README.md' % NAME, 'tests/test_action_wire_binary_inventory_115.py']
NOTE = '''> **Superseded count (2026-12-25).** `total_function_windows` of action-wire in `research/progress.json` now comes from
> [%s](../%s/README.md), which decides the list from the binary. The numbers below are
> derived from the registry; a refresh of this packet must not write its total to `research/progress.json`.

''' % (NAME, NAME)
EDITS = {
    'tests/test_action_wire_function_inventory_115.py': [(
        '''        total = json.loads((PKT / "summary.json").read_text())["total_function_windows"]
        row =''',
        '''        # The count in progress.json comes from the binary inventory; this older packet derives its own from the registry.
        newer = PKT.with_name("%s")
        total = json.loads((newer / "summary.json").read_text())["total_function_windows"]
        row =''' % NAME)],
    'tests/test_action_wire_owned_inventory_115.py': [(
        '''        self.assertEqual(len(counted), progress["total_function_windows"])
''',
        '''        newer = json.loads((PACKET.with_name("%s") / "summary.json").read_text())
        self.assertEqual(newer["total_function_windows"]["functions"], progress["total_function_windows"])
''' % NAME)],
}


def main():
    summary = json.loads((HERE / 'summary.json').read_text())
    path = ROOT / 'research/progress.json'
    text = path.read_text()
    doc = json.loads(text)
    style = next(s for s in ({'indent': 2}, {'indent': 1}, {'indent': 2, 'ensure_ascii': False}) if json.dumps(doc, **s) + '\n' == text)
    row = doc['components']['action-wire']
    row.update(raw_equal_bodies=summary['raw_equal_bodies'], normalized_only_bodies=summary['normalized_only_bodies'],
               total_function_windows=summary['total_function_windows']['functions'])
    row['evidence'] += [e for e in EVIDENCE if e not in row['evidence']]
    path.write_text(json.dumps(doc, **style) + '\n')
    for name, edits in EDITS.items():
        body = (ROOT / name).read_text()
        for old, new in edits:
            if new not in body:
                if body.count(old) != 1:
                    raise SystemExit('cannot place the edit in ' + name)
                body = body.replace(old, new)
        (ROOT / name).write_text(body)
    readme = (OLD / 'README.md').read_text()
    if NOTE not in readme:
        head, rest = readme.split('\n\n', 1)
        (OLD / 'README.md').write_text(head + '\n\n' + NOTE + rest)
    manifest = [line.split(None, 1)[1] for line in (OLD / 'MANIFEST.sha256').read_text().splitlines()]
    (OLD / 'MANIFEST.sha256').write_text(''.join('%s  %s\n' % (hashlib.sha256((OLD / n).read_bytes()).hexdigest(), n) for n in manifest))


main()
