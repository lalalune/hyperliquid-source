"""Offline checks of RE-006-node115-transport-4of4-dec24-source-positions."""
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'
PACKET = ITEMS / 'RE-006-node115-transport-4of4-dec24-source-positions'
NODE = ROOT / 'artifacts/node/115/hl-node'
sys.path.insert(0, str(PACKET))
import layout  # noqa: E402


def rows(path):
    with path.open() as stream:
        return list(csv.DictReader(stream, delimiter='\t', quoting=csv.QUOTE_NONE))


class SourcePositions(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/lock/driver.rs', 'harness/lock/lib.rs', 'layout.py', 'locations.tsv', 'offline.log', 'records.json', 'verify.py'])

    def test_the_positions_are_those_the_closure_lists(self):
        closure = {r['address']: r for r in rows(ITEMS / 'RE-012-i3911-transport-identity-closure/locations.tsv')}
        ours = rows(PACKET / 'locations.tsv')
        self.assertEqual((len(ours), sum(int(r['operands']) for r in ours)), (33, 97))
        probe = {a for a, r in closure.items() if r['compiled'] == 'probe only'}
        if probe:  # its owner may take the result over
            self.assertLessEqual(probe, {r['address'] for r in ours})
        for r in ours:
            self.assertEqual([r[k] for k in ('path', 'line', 'column')], [closure[r['address']][k] for k in ('path', 'line', 'column')])

    def test_layout_moves_text_and_changes_nothing_else(self):
        text = 'mod a;\nfn f() {\n    // note\n    g(1);\n}\nfn h() {}\n'
        rest, files = layout.lay_out(text, {'x.rs': [('fn f()', 'fn h()', '', '', [('', 'g(1)', 7, 3)])]})
        self.assertEqual(files['x.rs'].splitlines()[6][2:6], 'g(1)')
        self.assertEqual(files['x.rs'].split(), ['fn', 'f()', '{', 'g(1);', '}'])
        self.assertEqual(rest.split(), ['mod', 'a;', 'fn', 'h()', '{}', 'include!("x.rs");'])
        for bad in ([('', 'g(2)', 7, 3)], [('', 'g(1)', 1, 3)]):
            with self.assertRaises(ValueError):
                layout.lay_out(text, {'x.rs': [('fn f()', 'fn h()', '', '', bad)]})

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_records_agree_with_the_node(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        log = (PACKET / 'offline.log').read_text()
        self.assertTrue(log.endswith(run.stdout))
        self.assertEqual(run.stdout.count('control rejected'), 11)


if __name__ == '__main__':
    unittest.main()
