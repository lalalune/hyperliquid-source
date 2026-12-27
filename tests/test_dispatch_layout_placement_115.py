"""Static checks on the three #3924 dispatch objects, including simultaneous withholding."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-dispatch-layout-placement"
spec = importlib.util.spec_from_file_location("dispatch_layout_place", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class DispatchObjects(unittest.TestCase):
    def test_all_compiler_objects(self):
        raw = bytes.fromhex((v.SRC / "rebuilt.hex").read_text())
        objects = v.read(v.SRC / "objects.json")
        data, counts = bytearray(), []
        for mode in v.PROFILES:
            body, fields = v.compiler(v.uc.Object(bytes.fromhex(objects[mode])))
            data.extend(body)
            counts.append(len(fields))
        self.assertEqual(counts, [50, 37, 37])
        self.assertEqual(data, raw)

    def test_placeholder_and_addend(self):
        for raw, add in ((bytes([1, 0, 0, 0]), -4), (bytes(4), 0)):
            with self.assertRaisesRegex(ValueError, "field"):
                v.place(128, raw, [(0, 4, add, "drop")], {"drop": 256})

    def test_crossed_layout_calls(self):
        profiles = v.read(HERE / "records.json")["records"]
        for i in (1, 2):
            row = profiles[i]
            obj = v.uc.Object(bytes.fromhex(v.read(v.SRC / "objects.json")[row["profile"]]))
            raw, fields = v.compiler(obj)
            roles = {k: int(a, 16) for k, a in row["destinations"].items()}
            linked = v.place(row["start"], raw, fields, roles)
            self.assertEqual(v.digest(linked), row["linked_sha256"])
            roles["prepare"] = int(profiles[3-i]["destinations"]["prepare"], 16)
            self.assertNotEqual(linked, v.place(row["start"], raw, fields, roles))


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class DispatchPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()

    def test_replay(self):
        linked, report = v.calculate(self.image)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())
        self.assertEqual(report, v.read(HERE / "records.json"))
        self.assertEqual([row["gain"] for row in report["records"]], [193, 112, 112])

    def test_withhold_all_handlers(self):
        image = self.image
        raw = bytearray(image.data)
        for start, size, _ in v.PROFILES.values():
            off = image._offset(".text", start)
            raw[off:off+size] = bytes(size)
        original = image.body

        def guarded(addr, n):
            for start, size, _ in v.PROFILES.values():
                self.assertTrue(addr+n <= start or addr >= start+size)
            return original(addr, n)

        with patch.object(image, "data", raw), patch.object(image, "body", guarded):
            linked, _ = v.predict(image)
        self.assertEqual(linked, (HERE / "linked.bin").read_bytes())

    def test_inconsistent_commit_witness(self):
        image = self.image
        functions, shared = v.references(image)
        functions["number", "direct"] = functions["number", "timed"]
        with self.assertRaisesRegex(ValueError, "commit witnesses"):
            v.arguments(image, functions, shared, v.PROFILES["central"][0], "direct")

    def test_wrong_drop_slot(self):
        raw = v.read(v.SRC / "objects.json")["central"]
        with self.assertRaisesRegex(ValueError, "drop slot"):
            v.drop(self.image, v.uc.Object(bytes.fromhex(raw)), v.PROFILES["central"][0], 0)


if __name__ == "__main__":
    unittest.main()
