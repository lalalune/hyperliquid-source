import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3918-evm-action9-38d3490"
spec = importlib.util.spec_from_file_location("evm_action9_115", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


def mutated_image(data):
    # Image authenticates the immutable target; bypass that gate only to exercise mutation controls.
    image = object.__new__(packet.Image)
    image.data = data
    image.sections = packet.sections(data)
    return image


class EvmAction9Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = packet.TARGET.read_bytes()
        cls.image = packet.Image(cls.data)

    def test_recorded_facts(self):
        facts = packet.facts(self.image)
        self.assertEqual(facts, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(facts["functions"][1]["fde_bytes"], 999)
        self.assertEqual(facts["functions"][1]["aligned_slot_bytes"], 1008)
        self.assertEqual(facts["head_check"]["maximum_string_bytes"], 255)
        self.assertFalse(facts["byte_match"])
        self.assertFalse(facts["matched_window_registered"])
        self.assertFalse(facts["acceptance_gate_changed"])

    def test_call_mutation_rejected(self):
        data = bytearray(self.data)
        section = next(s for s in self.image.sections if s["address"] <= 0x38BFDD7 < s["address"] + s["size"])
        at = section["offset"] + 0x38BFDD7 - section["address"]
        data[at + 1] ^= 1
        with self.assertRaisesRegex(ValueError, "direct call destination"):
            packet.facts(mutated_image(bytes(data)))

    def test_head_check_mutation_rejected(self):
        data = bytearray(self.data)
        section = next(s for s in self.image.sections if s["address"] <= 0x38BEE80 < s["address"] + s["size"])
        at = section["offset"] + 0x38BEE80 - section["address"]
        data[at + 3] = 0x5F
        with self.assertRaisesRegex(ValueError, "96-byte minimum"):
            packet.facts(mutated_image(bytes(data)))

    def test_wrong_target_digest_rejected(self):
        with self.assertRaisesRegex(ValueError, "target digest"):
            packet.Image(self.data[:-1])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-action9-38d3490/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'negative-results.json', 'offline.log', 'records.json', 'target.txt', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name.lstrip("*")).read_bytes()).hexdigest(), expected)


if __name__ == "__main__":
    unittest.main()
