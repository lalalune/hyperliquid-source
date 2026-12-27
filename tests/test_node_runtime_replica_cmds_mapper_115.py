"""RE-012 partial packet: node #115 replica_cmds height mapper 0x595b520 (startup.rs:376/384) against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-replica-cmds-mapper'
SPEC = importlib.util.spec_from_file_location('replica_cmds_mapper_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ReplicaCmdsMapper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-replica-cmds-mapper/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/ext/Cargo.toml', 'model/ext/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/limited_display.rs', 'model/node/src/main.rs', 'model/node/src/startup.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        c = self.records["comparison"]
        self.assertEqual(self.records["target"]["bytes"], 1818)
        self.assertEqual(self.records["model"]["bytes"], 1803)
        self.assertFalse(self.records["model"]["raw_equal"])
        self.assertEqual((c["target_instructions"], c["model_instructions"]), (415, 414))
        self.assertEqual(c["aligned_equal_instructions"], 403)
        self.assertEqual(c["stack_masked_equal_instructions"], 403)
        self.assertEqual(len(c["residual_hunks"]), 7)
        self.assertEqual(self.records["controls_rejected"], 4)

    def test_residuals(self):
        hunks = self.records["comparison"]["residual_hunks"]
        self.assertEqual(hunks[1]["model"], ["cmp byte ptr [rsp + 8], 0"])
        self.assertEqual(hunks[1]["target"], ["cmp dword ptr [rsp + 8], 1", "jne T"])
        self.assertEqual(hunks[5]["target"][-2:], ["cmovae r15, r12", "cmovae r15, r12"])
        self.assertEqual(hunks[6]["model"][-1], "cmovae r15, r12")

    def test_literals_and_locations(self):
        facts = self.records["facts"]
        self.assertEqual(facts["0x459e84"], ".lz4")
        self.assertEqual(facts["0x44ea71"], "no date_dirs ")
        self.assertEqual(facts["0x439086"], "no non-zipped flns ")
        self.assertEqual(facts["0x64b6850"], "Location len 19 line 376 col 21")
        self.assertEqual(facts["0x64b6868"], "Location len 19 line 384 col 19")


if __name__ == "__main__":
    unittest.main()
