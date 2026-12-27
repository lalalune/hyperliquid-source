import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-007-i3920-child-netting-placement"
spec = importlib.util.spec_from_file_location("child_netting_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Guard:
    def __init__(self, image, change=None):
        self.image = image
        self.secs, self.slots, self.fdes = image.secs, image.slots, image.fdes
        self.change = change

    @property
    def data(self):
        return self

    def __getitem__(self, s):
        assert isinstance(s, slice)
        allow = [self.secs[k] for k in (".data.rel.ro", ".rodata")]
        if not any(t["offset"] <= s.start <= s.stop <= t["offset"] + t["size"] for t in allow):
            raise AssertionError("only data sections can be read by file offset")
        return self.image.data[s]

    def body(self, start, length):
        if start < v.END and start + length > v.START:
            raise AssertionError("overlap with central body")
        result = self.image.body(start, length)
        if start == self.change:
            return bytes([result[0] ^ 1]) + result[1:]
        return result


class ChildNetting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()

    def test_prediction_before_comparison(self):
        linked, values, evidence = v.predict(Guard(self.image), *v.inputs())
        self.assertEqual(len(values), 19)
        self.assertEqual([r["distinct_candidates"] for r in evidence], [8, 12])
        self.assertEqual(linked, self.image.body(v.START, v.END - v.START))
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        self.assertEqual(v.calculate(self.image)[1], json.loads((HERE / "records.json").read_bytes()))

    def test_peer_disagreement(self):
        with self.assertRaisesRegex(ValueError, "peer disagreement"):
            v.predict(Guard(self.image, 0x534A630 + 642), *v.inputs())

    def test_registered_helper(self):
        with self.assertRaisesRegex(ValueError, "registered helper"):
            v.fixed_roles(Guard(self.image, 0x26DBD40))

    def test_no_reference(self):
        with self.assertRaisesRegex(ValueError, "location ambiguity"):
            v.nearby(Guard(self.image), set())

    def test_wrong_source_location(self):
        _, _, locations = v.inputs()
        location = dict(locations[1595], file="missing/btree/map.rs")
        with self.assertRaisesRegex(ValueError, "source path"):
            v.location_candidates(Guard(self.image), location)

    def test_nonzero_placeholder(self):
        raw, fields, locations = v.inputs()
        body = bytearray(raw)
        body[306] = 1
        with self.assertRaisesRegex(ValueError, "field"):
            v.predict(Guard(self.image), bytes(body), fields, locations)
