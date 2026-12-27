"""Static replay of RE-008-i3928-delegator-summary-115 and its registry rows."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-delegator-summary-115"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


class DelegatorSummary(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--static"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_records_zero_non_relocation_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs],
                         [(0x3C3AE00, 0x3C3B2AE)])
        for r in recs:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertTrue(r["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        registry = byte_progress.load_registry(ROOT)
        chains = ReplacedRows(ROOT, registry)
        rows = {w["start"]: w for w in registry["windows"]
                if w["id"].startswith("node115-i3928-delegator-summary-")}
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(sorted(rows), sorted(r["start"] for r in recs))
        owners = {0x3C3AE00: "staking"}
        for r in recs:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["component"]), (r["end"], owners[r["start"]]))
            chains.pinned(w, lambda row: row["source"]["body_sha256"] == r["source_body_sha256"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-delegator-summary-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'dlg.rs', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
