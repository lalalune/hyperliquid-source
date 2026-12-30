"""The variant order of SetUsdcEvmContract: node #115, corrected harness source, saved build record."""
import contextlib
import hashlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-010-i3912-usdc-contract-variant-order'


def load():
    spec = importlib.util.spec_from_file_location('usdc_contract_variant_order_115', P / 'check.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Order(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.record = json.loads((P / 'rebuilt.json').read_text())

    def test_manifest(self):
        lines = (P / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual({x.split('  ', 1)[1] for x in lines},
                         {p.name for p in P.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-usdc-contract-variant-order/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'check.py', 'offline.log', 'rebuilt.json'])
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((P / rel).read_bytes()).hexdigest(), digest, rel)

    def test_node_source_and_build_agree(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.mod.check()
        self.assertIn(out.getvalue().strip(), (P / 'offline.log').read_text())

    def test_changed_record_is_refused(self):
        names = self.record['variant_names']
        for wrong in ([names[1], names[0], *names[2:]], names[:-1], ['d', 'b', 'l', 'L', 'i', 'o']):
            with self.assertRaises(AssertionError), contextlib.redirect_stdout(io.StringIO()):
                self.mod.check(dict(self.record, variant_names=wrong))
        with self.assertRaises(AssertionError), contextlib.redirect_stdout(io.StringIO()):
            self.mod.check(dict(self.record, body_sha256='0' * 64))

    def test_wrong_place_in_the_node_is_refused(self):
        target = self.mod.census.Target()
        with self.assertRaises((AssertionError, KeyError, ValueError)):
            self.mod.reader_names(target, self.mod.READERS[0] + 1)


if __name__ == '__main__':
    unittest.main()
