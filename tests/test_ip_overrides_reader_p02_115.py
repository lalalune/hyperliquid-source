"""Replay checks for RE-012-node115-ip-overrides-reader-p02 (IpOverrides rmp any_inner)."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-ip-overrides-reader-p02"


class IpOverridesReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("ip_overrides_reader_p02_115", PACKET / "run.py")
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()
        cls.plan = json.loads((PACKET / "plan.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-ip-overrides-reader-p02/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callees.py', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'plan.json', 'rebuild.sh', 'run.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals(self):
        self.assertEqual([(w["start"], w["end"] - w["start"], w["component"], w["dependency"]) for w in self.doc["windows"]],
                         [(0x1BB2790, 5283, "node-runtime", None), (0x49EEA80, 5283, "node-runtime", None)])
        self.assertEqual(len({w["body_sha256"] for w in self.doc["windows"]}), 1)
        self.assertEqual(self.doc["raw_equal_bytes"], 9949)

    def test_attribution(self):
        att, plan = self.run_module.attribution, self.plan
        reader = self.run_module.READER.format(crate="ip_overrides", type="IpOverrides")
        self.assertEqual(att(reader, plan, []), ("node-runtime", None))
        self.assertEqual(att(reader.replace("IpOverrides", "F1"), plan, []), (None, None))
        self.assertEqual(att(reader.replace("__Visitor", "__FieldVisitor"), plan, []), (None, None))
        self.assertEqual(att("rmp_serde::decode::any_num::<rmp_serde::decode::ReadRefReader<[u8]>, "
                             "serde_core::de::impls::BoolVisitor>", plan, []), (None, None))

    def test_log_records_result_and_control(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("verified 2 windows 10566 bytes 9949 raw-equal", log)
        self.assertIn("callees with equal size: 48 of 54", log)
        self.assertIn("size 5782", log)
        self.assertIn("control: saved windows not reproduced (expected)", log)

    def test_registered_rows_equal_the_packet(self):
        rows = {w["start"]: w for w in self.census.byte_progress.load_registry(ROOT)["windows"]}
        for w in self.doc["windows"]:
            row, = packet_rows(ROOT, [rows[w["start"]]], PACKET.name)
            self.assertEqual((row["end"], row["source"]["body_sha256"], row.get("dependency"), row["component"]),
                             (w["end"], w["body_sha256"], w["dependency"], w["component"]))


if __name__ == "__main__":
    unittest.main()
