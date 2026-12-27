"""Controls for the complete node #115 EMA observer comparison."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-ema-observe"
spec = importlib.util.spec_from_file_location("ema_observe_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class WithoutText:
    def __init__(self, image):
        self.image = image
        self.secs, self.slots, self.fdes = image.secs, image.slots, image.fdes

    @property
    def data(self):
        return self

    def __getitem__(self, key):
        for name in (".rodata", ".data.rel.ro", ".dynstr", ".dynsym", ".rela.dyn"):
            sec = self.secs[name]
            if key == slice(sec["offset"], sec["offset"] + sec["size"]):
                return self.image.data[key]
        raise AssertionError("unexpected file read")

    def body(self, *args):
        raise AssertionError("code read before comparison")


class Observer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.raw = (HERE / "object.bin").read_bytes()
        cls.doc = json.loads((HERE / "records.json").read_bytes())
        cls.linked = (HERE / "linked.bin").read_bytes()

    def test_replay(self):
        self.assertEqual(v.calculate(self.image, self.raw, self.doc["frame"]), (self.linked, self.doc))
        self.assertEqual(self.doc["raw_equal"], 789)
        self.assertEqual(len(self.raw), 846)
        self.assertEqual(self.doc["float_copies"], [47, 15, 3])

    def test_without_target_text(self):
        output, records, _ = v.predict(WithoutText(self.image), self.raw, v.FIELDS)
        self.assertEqual(output, self.linked)
        self.assertEqual(len(records), 16)
        mask = {pos+i for pos, _, _ in v.FIELDS for i in range(4)}
        self.assertEqual(len(mask), 64)
        self.assertTrue(all(a == b for i, (a, b) in enumerate(zip(output, self.raw)) if i not in mask))

    def test_every_field(self):
        for i, (pos, kind, addend) in enumerate(v.FIELDS):
            wrong = v.FIELDS.copy()
            wrong[i] = pos, kind, addend + 1
            with self.assertRaisesRegex(ValueError, "object shape"):
                v.predict(self.image, self.raw, wrong)
            with self.assertRaisesRegex(ValueError, "object shape"):
                v.predict(self.image, self.raw, v.FIELDS[:i] + v.FIELDS[i+1:])
        with self.assertRaisesRegex(ValueError, "nonzero placeholder"):
            v.predict(self.image, self.linked, v.FIELDS)

    def test_nonfield_mutation(self):
        mask = {p+j for p, _, _ in v.FIELDS for j in range(4)}
        # The last six bytes encode the indirect panic call and its displacement.
        opcode = v.SIZE - 6
        self.assertEqual(self.raw[opcode:opcode+2], b"\xff\x15")
        changed = bytearray(self.raw)
        changed[opcode] ^= 1
        with self.assertRaisesRegex(ValueError, "indirect call"):
            v.predict(self.image, changed, v.FIELDS)
        for i in (0, 436, opcode - 1):
            self.assertNotIn(i, mask)
            changed = bytearray(self.raw)
            changed[i] ^= 1
            with self.assertRaisesRegex(ValueError, "placed comparison"):
                v.calculate(self.image, changed, self.doc["frame"])

    def test_frame(self):
        frame = copy.deepcopy(self.doc["frame"])
        frame["cfa"] = frame["cfa"][:-2]
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.calculate(self.image, self.raw, frame)

    def test_ambiguous_pool(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            v.pool([[8, 12], [10], [10]])
        self.assertEqual(v.pool([[8, 15], [10], [11]]), (8, 10, 11))

    def test_wrong_helper(self):
        guard = WithoutText(self.image)
        guard.slots = dict(self.image.slots)
        key = int(self.doc["fields"][0]["target"], 16)
        del guard.slots[key]
        with self.assertRaisesRegex(ValueError, "helper slot"):
            v.predict(guard, self.raw, v.FIELDS)

    def test_registered_window(self):
        path = ROOT / "research/byte-windows/seven-consensus-01-1226.json"
        row, = [w for w in json.loads(path.read_bytes())["windows"] if w["start"] == v.START]
        self.assertEqual(row["source"]["body_sha256"], v.sha256(self.linked).hexdigest())
        self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], v.sha256(self.raw).hexdigest())
        self.assertEqual(row["end"] - row["start"], v.SIZE)
        self.assertEqual(row["component"], "consensus")
