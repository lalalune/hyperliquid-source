"""Replay the two archived Rayon symbols and exercise layout and unwind controls."""
from contextlib import redirect_stdout
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i11389-rayon-owned-jobs")
spec = spec_from_file_location("rayon_owned", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class OwnedJobs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.selected, cls.control = r.archived()

    def test_replay(self):
        output = StringIO()
        with redirect_stdout(output):
            linked, doc = r.report(self.image, self.selected, self.control)
        self.assertEqual(output.getvalue(), (PACKET / "offline.log").read_text())
        self.assertEqual(doc, (PACKET / "records.json").read_bytes())
        self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(linked[:667], self.image.body(r.COLD, 667))
        self.assertEqual(linked[667:], self.image.body(r.CROSS, 794))

    def test_layout(self):
        self.assertEqual(len(self.control[0]), 794)
        for pos in (293, 303):
            self.assertEqual(self.selected[r.CROSS][0][pos], 0x78)
            self.assertEqual(self.control[0][pos], 0x70)

    def test_fields(self):
        for va, (raw, fields, _, _) in self.selected.items():
            for j, key, wrong in ((0, "relaxation", ""), (1, "kind", 2),
                                  (2, "symbol", "_rjem_je_sdallocx"), (-2, "addend", 0),
                                  (-3, "tls_offset", -0x488)):
                bad = deepcopy(fields)
                bad[j][key] = wrong
                with self.subTest(va=va, field=j, key=key), self.assertRaises(ValueError):
                    r.place(va, raw, bad)
            start = fields[0]["offset"]-3
            for p in range(start, start+7):
                bad = bytearray(raw)
                bad[p] ^= 1
                with self.subTest(va=va, pos=p), self.assertRaises(ValueError):
                    r.place(va, bad, fields)

    def test_wrong_registry(self):
        data = deepcopy(self.selected[r.CROSS][2])
        data["542"] = self.selected[r.COLD][2]["456"]
        with self.assertRaisesRegex(ValueError, "panic location"):
            r.references(self.image, r.CROSS, data)

    def test_exception_edges(self):
        for va, (raw, fields, data, frame) in self.selected.items():
            for key in ("sites", "lsda", "cie", "cfa"):
                with self.subTest(va=va, key=key), self.assertRaisesRegex(ValueError, key):
                    r.inspect(self.image, va, raw, fields, data, {**frame, key: None})


if __name__ == "__main__":
    unittest.main()
