import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-arbitrum-contract-registry"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare, load_registry
from elf_index import sections
from verify_packets import parse_manifest, resolved

START, END = 0x154d390, 0x154e96a
WID = "node115-i3917-bridge-arbitrum-contract-registry-154d390"


def target_body():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sec = [s for s in sections(image) if s["name"] == ".text"][0]
    off = sec["offset"] + START - sec["address"]
    return image[off:off + END - START]


class TestBridgeI3917ArbitrumContractRegistry115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text())

    def test_manifest_sha256(self):
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 10)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_object_equal_outside_relocations(self):
        body = (PACKET / "registry.o.bin").read_bytes()
        rows = self.records["builds"]["probe"]["relocations"]
        self.assertEqual(len(rows), 90)
        result = compare(body, target_body(), rows)
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["non_relocation_bytes"], END - START - 360)

    def test_every_field_has_a_check(self):
        rows = self.records["builds"]["probe"]["relocations"]
        kinds = sorted({r["check"].split(":")[0] for r in rows})
        self.assertEqual(kinds, ["fde-start", "fde-start-fnptr", "got-import", "got-relative-data",
                                 "got-relative-fde", "location-cid", "location-equal", "plt",
                                 "rodata-literal-equal", "static-data", "vtable-shape-equal"])
        self.assertEqual(self.records["builds"]["probe"]["distinct_call_targets"], 14)

    def test_negative_control_differs(self):
        control = self.records["builds"]["control"]
        self.assertGreater(control["non_relocation_differences"], 0)
        self.assertNotEqual(control["bytes"], END - START)

    def test_registry_window(self):
        windows = [w for w in load_registry(ROOT)["windows"] if w["start"] < END and START < w["end"]]
        self.assertEqual([w["id"] for w in windows], [WID])
        self.assertEqual(windows[0]["component"], "bridge")


if __name__ == "__main__":
    unittest.main()
