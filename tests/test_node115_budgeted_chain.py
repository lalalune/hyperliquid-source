"""Target-grounded static controls for the bounded chain leaf."""
import importlib.util
import json
import mmap
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
path = ROOT/'tools/node115_budgeted_chain.py'
spec = importlib.util.spec_from_file_location('budgeted_chain', path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PACKET = m.PACKET


class BudgetedChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET/'records.json').read_text())
        cls.body = bytes.fromhex(cls.record['window']['body_hex'])
        cls.fde = bytes.fromhex(cls.record['window']['frame']['fde_bytes'])
        cls.cie = bytes.fromhex(cls.record['window']['frame']['cie_bytes'])

    def test_regeneration(self):
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)/'packet'
            m.generate(m.TARGET, dest)
            for name in ('README.md', 'records.json', 'verify.py', 'MANIFEST.sha256'):
                self.assertEqual((dest/name).read_bytes(), (PACKET/name).read_bytes())

    def test_wrong_digest_and_no_output(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d)/'bad'
            shutil.copyfile(m.TARGET, bad)
            with bad.open('r+b') as f:
                f.seek(m.START - 0x1000)
                byte = f.read(1)
                f.seek(m.START - 0x1000)
                f.write(bytes([byte[0] ^ 1]))
            dest = Path(d)/'out'
            with self.assertRaisesRegex(ValueError, 'digest'):
                m.generate(bad, dest)
            self.assertFalse(dest.exists())

    def test_mutated_body_rejected(self):
        bad = bytearray(self.body)
        bad[4] ^= 1
        with self.assertRaises(ValueError):
            m.decode(bad)
        with self.assertRaises(ValueError):
            m.decode(self.body[:-1])

    def test_shifted_fde_rejected(self):
        bad = bytearray(self.fde)
        bad[8] ^= 1
        with self.assertRaises(ValueError):
            m.frame(bad, self.cie)

    def test_wrong_callee_target_rejected(self):
        ref = self.record['direct_rel32_candidates'][0]
        ins = bytearray.fromhex(ref['bytes'])
        m.check_call(ref['site'], ins)
        ins[1] ^= 1
        with self.assertRaises(ValueError):
            m.check_call(ref['site'], ins)

    def test_boundary_rules(self):
        nodes = {10: (0, 20), 20: (0, 30), 30: (65535, 40), 40: (0, 40)}
        self.assertEqual(m.model(nodes, 10, 0), (1, 10, 0, 0))
        self.assertEqual(m.model(nodes, 10, 1), (1, 20, 0, 0))
        self.assertEqual(m.model(nodes, 10, 2), (0, 30, 0, 0))
        self.assertEqual(m.model(nodes, 10, 3), (0, 30, 1, 0))
        self.assertEqual(m.model(nodes, 30, 0), (0, 30, 0, 0))
        self.assertEqual(m.model(nodes, 40, 7), (1, 40, 0, 0))
        # Budget is a qword in rdx and the flag a word at
        # [rsi+0x2ca]: both read at native width.
        self.assertEqual(m.model(nodes, 10, (1 << 64) + 2), (0, 30, 0, 0))
        self.assertEqual(m.model({10: (65536, 20), 20: (1, 20)}, 10, 5),
                         (0, 20, 4, 0))
        with self.assertRaises(ValueError):
            m.model(nodes, 10, True)

        class SubInt(int):
            pass

        with self.assertRaises(ValueError):
            m.model(nodes, 10, SubInt(2))
        with self.assertRaises(ValueError):
            m.model({10: (SubInt(1), 20), 20: (1, 20)}, 10, 5)

    def test_model_reads_map_records_and_pointers_exactly(self):
        nodes = {10: (0, 20), 20: (1, 20)}
        self.assertEqual(m.model(nodes, 10, 5), (0, 20, 4, 0))

        class LyingMap(dict):
            def __getitem__(self, key):
                return (1, key)

        # A dict subclass must not fabricate the flag word the binary
        # reads at [rsi+0x2ca]; other containers refuse cleanly too.
        with self.assertRaises(ValueError):
            m.model(LyingMap(nodes), 10, 5)
        for bad_nodes in ([(0, 20)], 'nodes', None):
            with self.assertRaises(ValueError):
                m.model(bad_nodes, 10, 5)
        # The node record is the documented exact (u16, next) pair.
        for bad_entry in ([0, 20], (0,), (0, 20, 30), None):
            with self.assertRaises(ValueError):
                m.model({10: bad_entry, 20: (1, 20)}, 10, 5)
        # rsi and the [rsi+0x2d0] link are native pointers: bool and
        # float spellings never alias address 1, as start, as a stored
        # key, or as a successor.
        with self.assertRaises(ValueError):
            m.model({1: (1, 1)}, True, 5)
        with self.assertRaises(ValueError):
            m.model({1: (1, 1)}, 1.0, 5)
        with self.assertRaises(ValueError):
            m.model({True: (1, 1)}, 1, 5)
        with self.assertRaises(ValueError):
            m.model({10: (0, True), 1: (1, 1)}, 10, 5)
        with self.assertRaises(ValueError):
            m.model({10: (0, 20.0), 20: (1, 20)}, 10, 5)
        # A missing node refuses cleanly instead of a bare KeyError.
        with self.assertRaises(ValueError):
            m.model(nodes, 99, 5)
        # The link is read only past the flag-set and budget-empty
        # returns, so a malformed successor stays unread there.
        self.assertEqual(m.model({10: (1, 'x')}, 10, 5), (0, 10, 5, 0))
        self.assertEqual(m.model({10: (0, 'x')}, 10, 0), (1, 10, 0, 0))

    def test_readme_counts_match_json(self):
        r = self.record
        text = (PACKET/'README.md').read_text()
        for phrase in (f"**{r['window']['size']} bytes**",
                       f"**{len(r['instructions'])} instructions**",
                       f"**{len(bytes.fromhex(r['window']['padding_hex']))} padding bytes**",
                       f"**{len(r['callees'])} callees**",
                       f"**{len(r['direct_rel32_candidates'])} direct-reference candidate**",
                       f"({r['target']['size']:,} bytes)"):
            self.assertIn(phrase, text)
        self.assertIn(r['window']['body_sha256'], text)
        self.assertEqual(len([x for x in r['instructions'] if x['operation'] == 'ret']), 2)
        self.assertEqual(len([x for x in r['instructions'] if x['operation'].startswith(('jne ', 'je '))]), 3)
        self.assertEqual(r['rule']['output_size'], 32)
        self.assertEqual(r['window']['size'], r['window']['end']-r['window']['start'])
        self.assertEqual(sum(len(bytes.fromhex(i['bytes'])) for i in r['instructions']), r['window']['size'])

    def test_caller_context_corruption(self):
        raw = bytearray.fromhex(self.record['caller_context']['bytes'])
        self.assertEqual(m.decode_context(raw), self.record['caller_context']['instructions'])
        raw[9] ^= 1
        with self.assertRaises(ValueError):
            m.decode_context(raw)

    def test_frame_and_exact_decode(self):
        self.assertEqual(len(m.decode(self.body)), len(self.record['instructions']))
        self.assertEqual(m.frame(self.fde, self.cie), self.record['window']['frame'])


if __name__ == '__main__':
    unittest.main()
