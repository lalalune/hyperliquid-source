"""Hold-out controls for the three HIP-3 selection bodies."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-hipkey-relocation-fields"
spec = importlib.util.spec_from_file_location("hipkey_placement", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class HipKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.cases = v.inputs()
        cls.data = (HERE / "placed.bin").read_bytes()
        cls.report = json.loads((HERE / "records.json").read_bytes())

    def test_replay(self):
        output, report = v.calculate(self.image)
        self.assertEqual((output, report), (self.data, self.report))
        self.assertEqual([r["raw_before"] for r in report["records"]], [1663, 1638, 1639])

    def test_no_selector_operands(self):
        data = bytearray(self.image.data)
        for start, size, _ in v.LAYOUTS.values():
            offset = self.image._offset(".text", start)
            data[offset:offset+size] = bytes(size)
        with patch.object(self.image, "data", data):
            fixed = v.anchors(self.image, self.cases["central"][2])
            sec = self.image.secs[".rodata"]
            region = memoryview(data)[sec["offset"]:sec["offset"]+sec["size"]]
            output = []
            for name, case in self.cases.items():
                predicted, _ = v.predict(name, case, fixed, region, sec["address"])
                output.append(predicted)
            self.assertEqual(b"".join(output), self.data)

    def test_swap_same_stride(self):
        fixed = v.anchors(self.image, self.cases["central"][2])
        coin, maps = v.selectors(fixed[0], v.LAYOUTS["central"][2])
        maps[6], maps[12] = maps[12], maps[6]
        section = self.image.secs[".rodata"]
        region = memoryview(self.image.data)[section["offset"]:section["offset"]+section["size"]]
        with patch.object(v, "selectors", return_value=(coin, maps)):
            bad, _ = v.predict("central", self.cases["central"], fixed, region, section["address"])
        diff = {i for i, (x, y) in enumerate(zip(bad, self.data)) if x != y}
        first, second = set(range(827, 831)), set(range(1032, 1036))
        self.assertTrue(diff & first and diff & second and diff <= first | second)

    def test_bad_table_entry(self):
        table = copy.deepcopy(self.cases["recording"][2]["table"])
        table["fields"][8]["addend"] += 1
        section = self.image.secs[".rodata"]
        region = memoryview(self.image.data)[section["offset"]:section["offset"]+section["size"]]
        with self.assertRaisesRegex(ValueError, "table ambiguity"):
            v.jump_table(region, section["address"], v.LAYOUTS["recording"][0], table)

    def test_peer_disagreement(self):
        original = self.image.body
        def changed(addr, size):
            body = bytearray(original(addr, size))
            if addr == 0x22e56a0:
                body[1372] ^= 1
            return bytes(body)
        with patch.object(self.image, "body", changed), self.assertRaises(ValueError):
            v.anchors(self.image, self.cases["central"][2])


if __name__ == "__main__":
    unittest.main()
