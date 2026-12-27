"""Static controls for the ordered-group peer placement."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-selector-placement-115"
spec = importlib.util.spec_from_file_location("selector_placement", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class SelectorPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.obj = v.load()
        cls.bindings = v.peer_bindings(cls.image)
        cls.linked = (PACKET / "linked.bin").read_bytes()

    def test_replay(self):
        data, audit = v.calculate(self.image)
        self.assertEqual(data, self.linked)
        self.assertEqual(audit, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((audit["raw_before"], audit["raw_after"]), (1617, 1659))
        self.assertEqual(len(audit["iterator_matches"]), 3)

    def test_reader_has_no_selector(self):
        read = self.image.body

        class Withheld:
            fdes = self.image.fdes

            def body(self, addr, n):
                if addr < v.END and addr+n > v.START:
                    raise AssertionError("selector read")
                return read(addr, n)

        image = Withheld()
        body, _ = v.predict(image, self.obj, v.peer_bindings(image))
        self.assertEqual(body, self.linked)

    def test_other_iterator_copy(self):
        raw, fields, body, refs = self.obj
        literal, = [r for r in refs if r[3] in {f[3] for f in fields} and r[1] == 2]
        peer = dict(self.bindings)
        second = 0x37c3960
        peer[2, "Location"] = v.destination(self.image.body(second, len(body)), second, literal[0], literal[2])
        linked, report = v.predict(self.image, self.obj, peer)
        self.assertEqual(report["iterator"], hex(second))
        self.assertNotEqual(linked, self.linked)

    def test_no_shared_location(self):
        peer = dict(self.bindings)
        peer[2, "Location"] += 1
        with self.assertRaisesRegex(ValueError, "iterator ambiguity"):
            v.predict(self.image, self.obj, peer)

    def test_moved_classifier(self):
        peer = dict(self.bindings)
        peer[9, "resolve"] += 8
        data, _ = v.predict(self.image, self.obj, peer)
        changed = {i for i, (x, y) in enumerate(zip(self.linked, data)) if x != y}
        self.assertTrue(changed)
        self.assertEqual({104, 1144}, {p for p in (104, 1144) if changed.intersection(range(p, p+4))})
        self.assertLessEqual(changed, set(range(104, 108)) | set(range(1144, 1148)))

    def test_original_byte_survives(self):
        raw, *rest = self.obj
        bad = bytearray(raw)
        bad[27] ^= 1
        data, _ = v.predict(self.image, (bad, *rest), self.bindings)
        self.assertEqual([i for i, (x, y) in enumerate(zip(data, self.linked)) if x != y], [27])


if __name__ == "__main__":
    unittest.main()
