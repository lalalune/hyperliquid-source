"""RE-002 #11364: unwind verdicts of other-build windows recheck against node #115; negative controls rejected."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research' / 'work-items' / 'RE-002-i11364-build-variants'


def load_verify():
    spec = importlib.util.spec_from_file_location('build_variants_11364', PACKET / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BuildVariants115Test(unittest.TestCase):
    def test_static_verify(self):
        proc = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('4933 windows rechecked against #115', proc.stdout)
        self.assertEqual(proc.stdout.count(': rejected'), 14)
        self.assertNotIn('ACCEPTED', proc.stdout)

    def test_summary(self):
        doc = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(doc['totals']['open.equal']['windows'], 4904)
        self.assertEqual(doc['totals']['improved.equal']['windows'], 17)
        rows = [line.split('\t') for line in (PACKET / 'results.tsv').read_text().splitlines()[1:]]
        settled = sorted(r[0] for r in rows if r[2] == 'call-site-ranges')
        self.assertEqual(settled, ['3f1b650', '3f219a0', '3f25bd0'])

    def test_callsites(self):
        doc = json.loads((PACKET / 'callsites.json').read_text())
        self.assertEqual(sorted(doc), ['1826cd0', '18de720', '2fab5b0', '38907e0', '3f303b0', '47fea80'])
        self.assertTrue(all(w['same_behaviour'] for w in doc.values()))
        kinds = sorted(d['kind'] for w in doc.values() for d in w['rows'])
        self.assertEqual(kinds, ['leaf'] * 5 + ['sdallocx', 'tail jump'])


    def rows(self):
        return [line.split('\t') for line in (PACKET / 'results.tsv').read_text().splitlines()[1:]]

    def padding_row(self, mod, target, rows, ledger):
        """Index of a compared row whose bulk verdict is padding, as the bulk ledger still says."""
        windows = mod.compare.registry_windows(target)
        return next(n for n, r in enumerate(rows) if r[2] == 'padding' and int(r[0], 16) in windows
                    and ledger.get(int(r[0], 16), ('-',))[0] == 'padding')

    def test_window_closed_by_a_kept_build_is_allowed(self):
        mod = load_verify()
        target, ledger, rows = mod.unwind.load_target(), mod.compare.ledger(), self.rows()
        # 0x3f1b650, 0x3f219a0, 0x3f25bd0: call-site-ranges in the bulk ledger when this packet compared them,
        # equal there since amend.py folded in the kept codec build (d55d4dbcdf).
        for start in ('3f1b650', '3f219a0', '3f25bd0'):
            row = next(r for r in rows if r[0] == start)
            self.assertEqual(row[2], 'call-site-ranges')
            self.assertTrue(mod.compare.closed_by_kept_build(target, int(start, 16), row[2], ledger))
        # A later kept build that closes one more window must not break the check either.
        va = int(rows[self.padding_row(mod, target, rows, ledger)][0], 16)
        mod.check(target, ledger=dict(ledger) | {va: ('equal', mod.compare.digest(target.frame(va)), 'amend.py: control')})

    def test_reopened_or_unproven_change_is_rejected(self):
        mod = load_verify()
        target, ledger, rows = mod.unwind.load_target(), mod.compare.ledger(), self.rows()
        i = self.padding_row(mod, target, rows, ledger)
        va = int(rows[i][0], 16)
        # Equal to open: a bulk verdict recorded as equal while the bulk ledger now holds an open verdict.
        bad = [list(r) for r in rows]
        bad[i][2] = 'equal'
        with self.assertRaisesRegex(ValueError, 'bulk result changed'):
            mod.check(target, rows=bad)
        # Open to equal without a kept build, with a record that is not the node's, or open to another open verdict.
        good = mod.compare.digest(target.frame(va))
        for changed in (('equal', good, ''), ('equal', '0' * 16, 'amend.py: control'),
                        ('call-site-ranges', ledger[va][1], 'amend.py: control')):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'bulk result changed'):
                mod.check(target, ledger=dict(ledger) | {va: changed})
        # A window that the bulk ledger closed must stay closed: 0x3f1b650 back to call-site-ranges with a
        # bulk verdict recorded as equal is rejected.
        bad = [list(r) for r in rows]
        j = next(n for n, r in enumerate(rows) if r[0] == '3f1b650')
        bad[j][2] = 'equal'
        reopened = dict(ledger) | {0x3f1b650: ('call-site-ranges',) + ledger[0x3f1b650][1:]}
        with self.assertRaisesRegex(ValueError, 'bulk result changed'):
            mod.check(target, rows=bad, ledger=reopened)


if __name__ == '__main__':
    unittest.main()
