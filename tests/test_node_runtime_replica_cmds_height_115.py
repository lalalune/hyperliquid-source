"""RE-012 partial packet: node #115 startup.rs:364 last applied height from replica_cmds 0x595b1a0 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-replica-cmds-height'
SPEC = importlib.util.spec_from_file_location('replica_cmds_height_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ReplicaCmdsHeight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.model = (PACKET / 'model.bin').read_bytes()
        cls.document = VERIFY.build(cls.target, cls.model)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-replica-cmds-height/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.sh', 'model.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/ext/Cargo.toml', 'model/ext/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/lib.rs', 'model/node/src/main.rs', 'model/node/src/startup.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.model)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        c = self.records["comparison"]
        self.assertEqual(self.records["target"]["bytes"], 882)
        self.assertEqual(self.records["model"]["bytes"], 866)
        self.assertFalse(self.records["model"]["raw_equal"])
        self.assertEqual((c["target_instructions"], c["model_instructions"]), (212, 209))
        self.assertEqual(c["aligned_equal_instructions"], 193)
        self.assertEqual(c["stack_masked_equal_instructions"], 193)
        self.assertEqual(len(c["residual_hunks"]), 5)
        self.assertEqual(self.records["controls_rejected"], 4)

    def test_residual_is_epilogue_layout(self):
        hunks = self.records["comparison"]["residual_hunks"]
        self.assertEqual(hunks[0]["target"], ["mov rsi, qword ptr [rsp + 0x28]"])
        self.assertEqual(hunks[1]["model"], ["jmp T"])
        self.assertEqual(hunks[1]["target"][-1], "ret")
        self.assertEqual(hunks[3]["target"], ["jne T", "jmp T"])
        self.assertEqual(hunks[3]["model"][-1], "ret")

    def test_literals_and_location(self):
        facts = self.records["facts"]
        self.assertEqual(facts["0x9383d2"], "replica_cmds")
        self.assertEqual(facts["0x448b79"], "/data/")
        self.assertEqual(facts["0x439f33"], "no end heights found ")
        self.assertEqual(facts["0x64b6838"], "Location len 19 line 364 col 19")


if __name__ == "__main__":
    unittest.main()
