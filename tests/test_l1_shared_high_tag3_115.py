"""Static controls for RE-001 #3914. No compiler or network required."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-high-tag3"
SPEC = importlib.util.spec_from_file_location("tag3_probe", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class Tag3Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = probe.Image(probe.NODE, True)
        cls.target = cls.node.function(probe.START, probe.SIZE)
        cls.source = (PACKET / "body.bin").read_bytes()
        cls.record = json.loads((PACKET / "records.json").read_text())

    def test_complete_initializer(self):
        r = self.record
        self.assertEqual(probe.digest(self.source), r["probe_body_sha256"])
        self.assertEqual(probe.digest(self.target), r["target_body_sha256"])
        self.assertEqual(self.node.relative[0x64fdb90], probe.START)
        self.assertEqual(self.node.relative[0x64fdb30], 0x46e83c0)
        self.assertEqual(self.node.read(".rodata", 0x7db8d2, 16) + self.target[238:242], probe.EXTRA)
        fields = r["fields"]
        self.assertEqual(len(fields), 15)
        dest = {f["role"]: f["probe_va"] for f in fields}
        result = probe.check_fields(self.source, self.target, r["probe_start"], fields, dest)
        self.assertEqual(result, r["comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 217)

    def test_endpoint_bindings(self):
        for role, (address, size, _) in probe.ENDPOINTS.items():
            body = self.node.function(address, size)
            self.assertEqual(probe.digest(body), self.record["endpoints"][role]["target_sha256"])
        for slot, role in [(0x6493698, "call_once"), (0x64936a0, "call_mut"),
                           (0x64df9f0, "once"), (0x64df830, "unwrap")]:
            self.assertEqual(self.node.relative[slot], probe.ENDPOINTS[role][0])
        for va, name in [(0x64936a8, "once_location"), (0x646f278, "map_location")]:
            self.assertEqual(self.node.location(va), self.record["locations"][name])

    def test_negative_controls(self):
        self.assertEqual(probe.controls(self.source, self.target, self.record), 48)
        with self.assertRaisesRegex(ValueError, "wrong target"):
            probe.Image(PACKET / "body.bin", True)
        with self.assertRaisesRegex(ValueError, "FDE"):
            self.node.function(probe.START, probe.SIZE - 1)
