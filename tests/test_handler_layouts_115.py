"""Controls for timed and recording arm-89 target comparisons."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-handler-layouts"
spec = importlib.util.spec_from_file_location("arm89_layout", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Overlay:
    def __init__(self, image, target, offset=None):
        self.image, self.target, self.offset = image, target, offset
        self.fdes = image.fdes

    def body(self, addr, length):
        body = self.image.body(addr, length)
        if addr != self.target or self.offset is None:
            return body
        buf = bytearray(body)
        buf[self.offset] ^= 1
        return bytes(buf)

    def frame(self, addr):
        f = self.image.frame(addr)
        if addr == self.target and self.offset is None:
            f = copy.deepcopy(f)
            f["sites"] = f["sites"][:-1]
        return f


class Layouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()

    def test_replay(self):
        result = v.calculate(self.image)
        doc = json.loads((HERE/"records.json").read_bytes())
        blob = (HERE/"objects.bin").read_bytes()
        v.replay(self.image, blob, doc)
        self.assertEqual(sum(len(r["accesses"]) for r in doc["objects"]), 24)
        rows = result["comparisons"]
        self.assertEqual([(r["differing_bytes"], r["same_destinations"], r["frame_sites"])
                          for r in rows], [(74, 32, 10), (84, 35, 17), (111, 43, 24)])

    def test_object_corruption(self):
        doc = json.loads((HERE/"records.json").read_bytes())
        blob = (HERE/"objects.bin").read_bytes()
        for row in doc["objects"]:
            for pos in row["accesses"]:
                changed = bytearray(blob)
                changed[row["source_offset"] + pos["source"]] ^= 1
                with self.assertRaisesRegex(ValueError, "context displacement"):
                    v.replay(self.image, bytes(changed), doc)
            changed = bytearray(blob)
            changed[row["source_offset"] + row["compiler_fields"][0]] = 1
            with self.assertRaisesRegex(ValueError, "compiler fields"):
                v.replay(self.image, bytes(changed), doc)

    def test_lengths_and_crossed_layouts(self):
        doc = json.loads((HERE/"records.json").read_bytes())
        blob = (HERE/"objects.bin").read_bytes()
        for row in doc["objects"]:
            bad = copy.deepcopy(doc)
            bad["objects"][doc["objects"].index(row)]["source_length"] -= 1
            with self.assertRaisesRegex(ValueError, "object extent"):
                v.replay(self.image, blob, bad)
        for a, b in ((1, 2), (3, 4)):
            builds = list(v.stored(blob, doc["objects"]))
            builds[a], builds[b] = builds[b], builds[a]
            with self.assertRaisesRegex(ValueError, "object extent"):
                v.replay(self.image, blob, doc, builds)

    def test_registry_keeps_extents(self):
        shard = ROOT / "research/byte-windows/ported-codex-branches-115.json"
        rows = json.loads(shard.read_bytes())["windows"]
        for obj in json.loads((HERE/"records.json").read_bytes())["objects"]:
            row, = [r for r in rows if r["start"] == obj["start"]]
            self.assertEqual(row["comparison_mode"], "extent-mismatch")
            self.assertEqual(row["source"]["length"], obj["source_length"])
            self.assertEqual(row["source"]["offset"], obj["source_offset"])
            self.assertEqual(row["source"]["body_sha256"], obj["source_sha256"])
            self.assertNotEqual(row["end"] - row["start"], obj["source_length"])
            self.assertIsNone(row.get("relocations"))

    def test_routes_and_result(self):
        for row in v.routes(self.image):
            for key in ("wrapper_call", "switch_call"):
                with self.assertRaisesRegex(ValueError, "entry route"):
                    v.calculate(Overlay(self.image, int(row[key], 16), 1))
        for addr in v.HANDLERS:
            with self.assertRaisesRegex(ValueError, "result"):
                v.calculate(Overlay(self.image, addr + 0x982, 6))

    def test_each_layout_field(self):
        for spec in v.SPEC:
            for start in spec[0]:
                for pos in spec[2]:
                    with self.assertRaisesRegex(ValueError, "layout"):
                        v.compare(Overlay(self.image, start, pos), spec)

    def test_every_reference(self):
        for spec in v.SPEC:
            for offsets in spec[3].values():
                for offset in offsets.split():
                    pos = int(offset, 16)
                    for start in spec[0]:
                        with self.assertRaisesRegex(ValueError, "reference|specialized"):
                            v.compare(Overlay(self.image, start, pos), spec)

    def test_prefix_and_other_bytes(self):
        for spec in v.SPEC:
            for addr in spec[0]:
                with self.assertRaisesRegex(ValueError, "instruction"):
                    v.compare(Overlay(self.image, addr, min(spec[2])-1), spec)
                with self.assertRaisesRegex(ValueError, "unexplained"):
                    v.compare(Overlay(self.image, addr, 0), spec)

    def test_frame(self):
        for spec in v.SPEC:
            for start in spec[0]:
                with self.assertRaisesRegex(ValueError, "unwind"):
                    v.compare(Overlay(self.image, start), spec)
