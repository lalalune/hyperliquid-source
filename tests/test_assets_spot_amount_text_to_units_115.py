"""RE-004 #3908: spot amount text -> decimal -> units -> stored balance, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-amount-text-to-units"


def load():
    spec = importlib.util.spec_from_file_location("spot_amount_text_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SpotAmountTextToUnits115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.image, cls.scaler_image, cls.blob = cls.mod.load()
        cls.machine = cls.mod.build_machine(cls.image)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-amount-text-to-units/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'balances.tsv', 'emulate.py', 'offline.log', 'summary.json', 'vectors.tsv', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_known_parse_results(self):
        parse = lambda t: self.mod.parse_text(self.machine, t)  # noqa: E731
        self.assertEqual(parse("1.23"), ("ok", 0x20000, 0, 123, 0))
        self.assertEqual(parse("1e3"), ("ok", 0, 0, 1000, 0))
        self.assertEqual(parse("79228162514264337593543950336"), ("ok", 0, 0xFFFFFFFF, 0xFFFFFFFA, 0xFFFFFFFF))
        self.assertEqual(parse("-0"), ("ok", 0, 0, 0, 0))
        self.assertEqual(parse("-1e-310"), ("ok", 0x80000000, 0, 0, 0))
        self.assertEqual(parse(" 1"), ("err", 0xB0))

    def test_tolerance_edge(self):
        ok = self.mod.parse_text(self.machine, "1.230009")
        self.assertEqual(self.mod.scale(self.scaler_image, ok, 1, 2), ("ok:123", 1))
        bad = self.mod.parse_text(self.machine, "1.23001")
        self.assertEqual(self.mod.scale(self.scaler_image, bad, 1, 2), ("err", 0))

    def test_balance_edges(self):
        m = self.mod.apply_machine(self.image)
        top = (1 << 64) - 1
        # credit overflow saturates with the total alert; debit over total panics
        self.assertEqual(self.mod.apply_once(m, top, 0, 0, 0, 0, 5, 0), ("%d,0,0" % top, [0x6487460], 1))
        self.assertEqual(self.mod.apply_once(m, 4, 0, 0, 0, 1, 5, 0)[0], "panic")
        # hold underflow clamps to zero with the hold alert
        self.assertEqual(self.mod.apply_once(m, 9, 2, 0, 0, 1, 5, 0), ("4,0,0", [0x6487478], 0))

    def test_corrupted_row_is_detected(self):
        text = (PKT / "vectors.tsv").read_text()
        good = "312e3233\tok\t0x20000\t0x0\t0x7b\t0x0\t1\t2\tok:123\t0"
        self.assertIn(good, text)
        rows, _ = self.mod.generate(self.image, self.scaler_image, texts=["1.23"])
        self.assertIn(good, rows)
        self.assertNotIn(good.replace("ok:123", "ok:124"), rows)


if __name__ == "__main__":
    unittest.main()
