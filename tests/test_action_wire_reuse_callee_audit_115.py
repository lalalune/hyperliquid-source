"""RE-005 reuse callee audit: reused RE-010 Action windows must call what their canonical calls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-reuse-callee-audit"
NODE = ROOT / "artifacts/node/115/hl-node"


def load():
    spec = importlib.util.spec_from_file_location("reuse_callee_audit", PACKET / "audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReuseCalleeAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = load()
        cls.table = json.loads((PACKET / "table.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-reuse-callee-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'audit.py', 'first-decoder-record.json', 'offline.log', 'snapshot/first-serializer-record.json', 'table.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verdict_is_worst_site(self):
        for row in self.table["rows"]:
            found = set(s["result"] for s in row["sites"])
            want = next((k for k in self.audit.ORDER if k in found), "no-calls")
            self.assertEqual(row["verdict"], want, row["start"])
            for s in row["sites"]:
                if s["result"] == "fde-size-differs":
                    self.assertNotEqual(s["canonical_size"], s["copy_size"])
                if s["result"] in ("identical-body", "displacement-only"):
                    self.assertEqual(s["canonical_size"], s["copy_size"])

    def test_no_failing_copy_registered_from_re010_bodies(self):
        bad = self.audit.failing()
        self.assertTrue(bad)
        shard = json.loads(self.audit.SHARD.read_text())["windows"]
        held = [w["id"] for w in shard if w["start"] in bad and self.audit.source_packet(w)]
        self.assertEqual(held, [])

    def test_reuse_label_follows_compiled_function(self):
        shard = json.loads(self.audit.SHARD.read_text())["windows"]
        for packet in self.audit.PACKETS:
            records = self.audit.load(packet, current=True)
            canon = self.audit.canonical_of(records)
            for w in shard:
                if self.audit.source_packet(w) != packet:
                    continue
                labelled = w["source_kind"].endswith(self.audit.SUFFIX)
                self.assertEqual(labelled, canon[w["start"]]["start"] != w["start"], w["id"])

    @unittest.skipUnless(NODE.exists(), "target binary not present")
    def test_table_recomputes_from_target(self):
        doc = self.audit.table(self.audit.Image(NODE.read_bytes()))
        self.assertEqual(json.dumps(doc, indent=1) + "\n", (PACKET / "table.json").read_text())


if __name__ == "__main__":
    unittest.main()
