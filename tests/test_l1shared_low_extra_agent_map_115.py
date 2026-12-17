"""Static checks for the owned Vec ExtraAgent serializer, issue #3914."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch


PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-l1shared-low-extra-agent-map"
SPEC = importlib.util.spec_from_file_location("extra_agent_map_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ExtraAgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.elf = probe.Elf((probe.ROOT / "artifacts/node/115/hl-node").read_bytes())

    def test_complete_comparison(self):
        r = self.record
        self.assertEqual(probe.digest(self.elf.data), r["target_sha256"])
        target = self.elf.read(probe.START, probe.END - probe.START)
        self.assertEqual(target.hex(), r["target_hex"])
        source = (PACKET / "body.bin").read_bytes()
        self.assertEqual(source.hex(), r["compiled_hex"])
        result = probe.assess(source, target, r["compiled_start"], r["fields"])
        self.assertEqual(result, r["byte_comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 719)
        self.assertEqual(probe.mutations(r), 1555)
        for name, value in r["source_hashes"].items():
            self.assertEqual(probe.digest((PACKET / "harness" / name).read_bytes()), value)

    def test_wrong_helper_or_literal(self):
        addresses = {x[3]: x[3] for x in probe.EXPECTED}
        self.assertEqual(probe.check_helpers(self.elf, addresses, True), self.record["target_helpers"])
        wrong = dict(addresses)
        wrong[0x3d4f9a0] = addresses[0x3d50540]
        with self.assertRaises(ValueError):
            probe.check_helpers(self.elf, wrong, True)
        read = self.elf.read
        for location in (0x459f78, 0x455d40, 0x7c65df):
            def changed(va, length):
                body = read(va, length)
                if va == location:
                    return bytes([body[0] ^ 1]) + body[1:]
                return body
            with patch.object(self.elf, "read", changed), self.assertRaises(ValueError):
                probe.check_helpers(self.elf, addresses, True)
