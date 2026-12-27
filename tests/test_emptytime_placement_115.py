"""Negative controls for the empty-context preflight."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-emptytime-placement-115"
spec = importlib.util.spec_from_file_location("preflight_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Preflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.obj = v.load()
        cls.linked = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        linked, report = v.calculate(self.image)
        self.assertEqual(linked, self.linked)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((report["raw_before"], report["raw_after"]), (2703, 2805))

    def test_no_subject_reads(self):
        image = self.image
        lo = image._offset(".text", v.START)
        hi = lo + v.END - v.START

        class Guard:
            def __getitem__(self, key):
                if key.start < hi and key.stop > lo:
                    raise AssertionError("preflight data read")
                return image.data[key]

        class Withheld:
            fdes, secs, data = image.fdes, image.secs, Guard()
            _offset = image._offset

            def body(self, start, size):
                if start < v.END and start+size > v.START:
                    raise AssertionError("preflight FDE read")
                return image.body(start, size)

        self.assertEqual(v.predict(Withheld(), self.obj)[0], self.linked)

    def test_no_cleanup_link(self):
        candidates = v.windows("fp-foundation", "or_default")
        with self.assertRaisesRegex(ValueError, "cleanup chain"):
            v.path_to(self.image, candidates, 0)

    def test_no_literal(self):
        with self.assertRaisesRegex(ValueError, "ambiguity"):
            v.literal(self.image, bytes.fromhex("a034f59c591194ac"))

    def test_perturbed_peer(self):
        image = self.image

        class Wrong:
            fdes = image.fdes

            def body(self, start, size):
                b = bytearray(image.body(start, size))
                if start == 0x3bec320:
                    b[0x515] ^= 1
                return b

        with self.assertRaisesRegex(ValueError, "peer pair"):
            v.predict(Wrong(), self.obj)

    def test_nonfield(self):
        raw, *rest = self.obj
        bad = bytearray(raw)
        bad[28] ^= 1
        data, _ = v.predict(self.image, (bad, *rest))
        self.assertEqual([i for i, (x, y) in enumerate(zip(data, self.linked)) if x != y], [28])


if __name__ == "__main__":
    unittest.main()
