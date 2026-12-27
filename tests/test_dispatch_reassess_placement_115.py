"""Controls for #3924 central reassessment operand selection."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-reassess-placement"
spec = importlib.util.spec_from_file_location("reassess_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Objects(unittest.TestCase):
    def test_objects(self):
        models, helpers = v.inputs()
        self.assertEqual([len(models[s][1]) for s in [v.START, *v.PEERS]], [33, 41, 41])
        self.assertEqual(len(bytes.fromhex(helpers["iterator"]["body"])), 938)
        self.assertEqual(len(bytes.fromhex(helpers["drop"]["body"])), 456)

    def test_changed_helper(self):
        helper = v.read(HERE / "helpers.json")["drop"]
        helper["fields"][0][2] = 0
        with self.assertRaisesRegex(ValueError, "helper field"):
            v.helper(None, helper)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Central(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.models, cls.helpers = v.inputs()

    def test_replay(self):
        body, report = v.calculate(self.image)
        self.assertEqual(body, (HERE / "linked.bin").read_bytes())
        self.assertEqual(report, v.read(HERE / "records.json"))
        self.assertEqual(report["gain"], 129)
        self.assertEqual(report["counts"], {"both peers": 19, "nearest helper": 4, "caller": 6, "registered": 4})

    def test_withheld(self):
        image = self.image
        data = bytearray(image.data)
        p = image._offset(".text", v.START)
        data[p:p+v.END-v.START] = bytes(v.END-v.START)
        original = image.body

        def guarded(a, n):
            self.assertTrue(a+n <= v.START or a >= v.END)
            return original(a, n)

        with patch.object(image, "data", data), patch.object(image, "body", guarded):
            body, _ = v.predict(image, self.models, self.helpers)
        self.assertEqual(body, (HERE / "linked.bin").read_bytes())

    def test_different_call(self):
        with self.assertRaisesRegex(ValueError, "caller disagreement"):
            v.callers(self.image, v.CALLERS["entry_credit"] + v.CALLERS["or_credit"])

    def test_shifted_peer(self):
        models = self.models.copy()
        addr = v.PEERS[0]
        raw, fields = models[addr]
        pos, kind, add, label = fields[0]
        models[addr] = raw, [(fields[1][0], kind, add, label)] + fields[1:]
        with self.assertRaisesRegex(ValueError, "peer disagreement"):
            v.peer(self.image, models, (kind, add, label))

    def test_wrong_helper_copy(self):
        def farthest(image, source):
            return list(reversed(original(image, source)))

        original = v.helper
        with patch.object(v, "helper", farthest):
            body, _ = v.predict(self.image, self.models, self.helpers)
        self.assertNotEqual(body, (HERE / "linked.bin").read_bytes())


if __name__ == "__main__":
    unittest.main()
