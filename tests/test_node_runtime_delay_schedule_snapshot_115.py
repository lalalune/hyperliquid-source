"""RE-012 partial packet: node #115 delay schedule snapshot 0x4fbb630 against the clean-room model."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-delay-schedule-snapshot'
SPEC = importlib.util.spec_from_file_location('delay_schedule_snapshot_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class DelayScheduleSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.models = {name: (PACKET / spec[3]).read_bytes() for name, spec in VERIFY.FUNCS.items()}
        cls.document = VERIFY.build(cls.target, cls.models)
        cls.records = json.loads((PACKET / 'records.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-delay-schedule-snapshot/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'experiments.py', 'model-delay-schedule.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/base/Cargo.toml', 'model/base/src/lib.rs', 'model/logs/Cargo.toml', 'model/logs/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/connections.rs', 'model/node/src/main.rs', 'model/node/src/profiled_mutex.rs', 'model/sampler/Cargo.toml', 'model/sampler/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, name = line.split(None, 1)
            data = (PACKET / name.lstrip('*')).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, name)

    def test_records_rederive(self):
        self.document['controls_rejected'] = VERIFY.controls(self.target, self.models)
        self.assertEqual(self.records, self.document)

    def test_partial_numbers(self):
        f = self.records["functions"]["delay-schedule"]
        c = f["comparison"]
        self.assertEqual((f["target"]["bytes"], f["model"]["bytes"]), (976, 980))
        self.assertFalse(f["model"]["raw_equal"])
        self.assertEqual((c["target_instructions"], c["model_instructions"]), (214, 215))
        self.assertEqual(c["aligned_equal_instructions"], 206)
        self.assertEqual(len(c["residual_hunks"]), 8)
        self.assertEqual(self.records["controls_rejected"], 4)

    def test_literal_and_locations(self):
        facts = self.records["facts"]
        self.assertEqual(facts["0x649f950"], "Location len 23 line 169 col 45")
        self.assertEqual(facts["0x64b0c18"], "Location len 33 line 62 col 13")
        self.assertEqual(facts["0x64a3eb8"], "Location len 90 line 306 col 46")


if __name__ == '__main__':
    unittest.main()
