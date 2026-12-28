"""Replay and negative controls for RE-012-node115-ip-overrides-bytes-seq."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-ip-overrides-bytes-seq"


class IpOverridesBytesSeq(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("ip_overrides_bytes_seq_115", PACKET / "run.py")
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()      # bytes, extents, digests and one flipped byte per window
        cls.plan = json.loads((PACKET / "plan.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-ip-overrides-bytes-seq/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'plan.json', 'run.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals(self):
        self.assertEqual([(w["start"], w["end"] - w["start"], w["component"], w["dependency"]) for w in self.doc["windows"]],
                         [(0x1834FA0, 334, "node-runtime", None), (0x480D3A0, 334, "node-runtime", None)])
        self.assertEqual(len({w["body_sha256"] for w in self.doc["windows"]}), 1)
        self.assertEqual(self.doc["raw_equal_bytes"], 638)

    def test_attribution(self):
        att, plan = self.run_module.attribution, self.plan
        vs = ("<<ip_overrides::IpOverrides as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>"
              "::visit_seq::<serde_core::de::value::SeqDeserializer<core::iter::adapters::copied::Copied<X>, E>>")
        self.assertEqual(att(vs, plan, []), ("node-runtime", None))
        self.assertEqual(att(vs.replace("IpOverrides", "F1"), plan, []), (None, None))
        self.assertEqual(att(vs.replace("SeqDeserializer", "SeqAccess"), plan, []), (None, None))
        self.assertEqual(att("<serde_core::de::impls::BoolVisitor as serde_core::de::Visitor>::visit_u8::<E>", plan, []), (None, None))

    def test_registered_rows_equal_the_packet(self):
        rows = {w["start"]: w for w in self.census.byte_progress.load_registry(ROOT)["windows"]}
        for w in self.doc["windows"]:
            row, = packet_rows(ROOT, [rows[w["start"]]], PACKET.name)
            self.assertEqual((row["end"], row["source"]["body_sha256"], row.get("dependency"), row["component"]),
                             (w["end"], w["body_sha256"], w["dependency"], w["component"]))


if __name__ == "__main__":
    unittest.main()
