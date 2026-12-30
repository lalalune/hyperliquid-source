"""RE-005 #3912. Placement, data objects and registry rows of the ported action-wire bodies."""
import copy
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-branch-port"
NODE = ROOT / "artifacts/node/115/hl-node"
try:
    import capstone  # noqa: F401
except ImportError:
    capstone = None


def module(name):
    """Load one packet script; data.py and register.py import place by name."""
    before = {k: sys.modules.pop(k, None) for k in ("place",)}
    sys.path.insert(0, str(PACKET))
    try:
        spec = importlib.util.spec_from_file_location("branch_port_" + name, PACKET / f"{name}.py")
        value = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(value)
        return value
    finally:
        sys.path.remove(str(PACKET))
        for key, old in before.items():
            sys.modules.pop(key, None)
            if old is not None:
                sys.modules[key] = old


class Files(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-branch-port/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'data.bin', 'data.json', 'data.py', 'offline.log', 'place.py', 'placed.bin', 'records.json', 'register.py', 'specs.json'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual({line.split("  ")[1] for line in lines},
                         {p.name for p in PACKET.iterdir() if p.is_file() and p.name != "MANIFEST.sha256"})
        for line in lines:
            want, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)


@unittest.skipUnless(capstone and NODE.is_file() and NODE.stat().st_size > 1 << 20, "capstone or node #115 unavailable")
class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.place = module("place")
        cls.node = cls.place.Node()
        cls.specs = {s["start"]: s for s in json.loads((PACKET / "specs.json").read_text())["windows"]}

    def test_everything_recomputes(self):
        blob, document = self.place.build(self.node)
        self.assertEqual(blob, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(self.place.encode(document), (PACKET / "records.json").read_text())
        self.assertEqual((len(document["records"]), len(blob)), (23, 58217))
        self.assertTrue(all(r["object_equal_bytes_outside_fields"] == r["bytes"] - r["object_field_bytes"]
                            for r in document["records"]))

    def test_data_objects_recompute(self):
        data = module("data")
        blob, text = data.build(self.node)
        self.assertEqual(blob, (PACKET / "data.bin").read_bytes())
        self.assertEqual(text, (PACKET / "data.json").read_text())
        self.assertEqual((len(json.loads(text)), len(blob)), (15, 1648))

    def test_registry_rows(self):
        module("register").check()

    def test_corruption_is_rejected(self):
        cache = {}
        for start in (0x4d90ee0, 0x4ee1950, 0x561b850):
            spec = self.specs[start]
            data, fields = self.place.load(spec, cache)
            self.place.place(self.node, spec, data, fields)
            masked = {f["offset"] + i for f in fields for i in range(-3 if "relaxation" in f else 0, 4)}
            for at in [i for i in range(len(data)) if i not in masked][::97]:
                damaged = bytearray(data)
                damaged[at] ^= 1
                with self.assertRaises(ValueError):
                    self.place.place(self.node, spec, bytes(damaged), fields)
            with self.assertRaises(ValueError):  # an unrecorded field keeps its zero displacement
                self.place.place(self.node, spec, data, fields[1:])
            moved = copy.deepcopy(fields)
            moved[0]["offset"] += 1
            with self.assertRaises(ValueError):
                self.place.place(self.node, spec, data, moved)
            shorter = {**spec, "end": spec["end"] - 1}
            with self.assertRaises(ValueError):
                self.place.place(self.node, shorter, data[:-1], fields)

    def test_wrong_destination_is_rejected(self):
        spec = self.specs[0x4d90ee0]
        data, fields = self.place.load(spec, {})
        body, _, rows = self.place.place(self.node, spec, data, fields)
        sites = self.place.operands(body, spec["start"])
        for field, row in zip(sorted(fields, key=lambda f: f["offset"]), rows):
            damaged = bytearray(body)
            value, = struct.unpack_from("<i", body, field["offset"])
            struct.pack_into("<i", damaged, field["offset"], value + 1)
            with self.assertRaises(ValueError):
                self.place.audit(self.node, spec, bytes(damaged), field, sites)
            with self.assertRaises(ValueError):
                self.place.audit(self.node, spec, body, {**field, "kind": 2 if row["to"] != "data" else 4}, sites)


if __name__ == "__main__":
    unittest.main()
