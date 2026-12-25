import csv, importlib.util, io, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-001-i3925-vaults-function-inventory'
spec = importlib.util.spec_from_file_location('vaults_inventory', PKT / 'inventory.py')
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)


def stored():
    return list(csv.DictReader(io.StringIO((PKT / 'inventory.tsv').read_text()), delimiter='\t'))


class VaultsFunctionInventory(unittest.TestCase):
    def setUp(self):
        self.fdes, self.ledger, self.decisions = inv.load_inputs()
        self.rows = stored()
        self.reg = {int(r['start'], 16): r['registered'] for r in self.rows if r['registered']}

    def test_check_passes(self):
        r = subprocess.run([sys.executable, str(PKT / 'inventory.py')], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('vaults 235 functions 355038 B', r.stdout)

    def test_counts(self):
        v = [r for r in self.rows if r['owner'] == 'vaults']
        self.assertEqual(len(v), 235)
        states = [r['state'] for r in v]
        self.assertEqual((states.count('raw-equal'), states.count('relocation-only'), states.count('extent-mismatch'), states.count('uncompared')), (187, 45, 0, 3))

    def test_tag_52_selects_a_vault_even_if_the_inline_guard_is_registered_as_dex(self):
        sites = (0x2bef4a0, 0x54cb650, 0x54cb960)
        previous = dict(self.reg)
        previous.update({site: 'dex-registry' for site in sites})
        rows = inv.decide(self.fdes, self.ledger, self.decisions, previous)
        for site in sites:
            self.assertEqual(self.reg[site], 'vaults')
            self.assertEqual((rows[site]['owner'], rows[site]['rule']), ('vaults', 'decision'))
            self.assertEqual(int(rows[site]['bytes']), 777)

    def test_rows_are_fde_extents(self):
        for r in self.rows:
            f = self.fdes[int(r['start'], 16)]
            self.assertEqual((f['end_va'], f['size']), (r['end'], r['bytes']))

    def test_control_dropped_decision_changes_owner(self):
        d = dict(self.decisions)
        del d[0x44f9110]
        rows = inv.decide(self.fdes, self.ledger, d, self.reg)
        self.assertNotEqual(rows[0x44f9110]['owner'], 'vaults')

    def test_control_ledger_flip_changes_owner(self):
        led = dict(self.ledger)
        led[0x44a97b0] = dict(led[0x44a97b0], owner='risk')
        rows = inv.decide(self.fdes, led, self.decisions, self.reg)
        self.assertEqual(rows[0x44a97b0]['owner'], 'risk')

    def test_control_registry_alone_does_not_decide_ledger_rows(self):
        reg = dict(self.reg)
        reg[0x2881ac0] = 'vaults'
        rows = inv.decide(self.fdes, self.ledger, self.decisions, reg)
        self.assertEqual(rows[0x2881ac0]['owner'], 'action-wire')


if __name__ == '__main__':
    unittest.main()
