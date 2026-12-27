"""Static replay of RE-008-node115-l1map-from-iter-batch-26 and its registry rows."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-l1map-from-iter-batch-26"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


# Extents registered by another window while this packet waited to be pushed (see README).
ALREADY_REGISTERED = {0x3BCBB10, 0x3BCC710}


class L1MapFromIterBatch26(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--static"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_records_zero_non_relocation_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs],
                         [(0x3BCB350, 0x3BCB547), (0x3BCBB10, 0x3BCBC78), (0x3BCC710, 0x3BCC837)])
        for r in recs:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertTrue(r["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        rows = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-l1map-from-iter-b26-")}
        recs = [r for r in json.loads((PACKET / "records.json").read_text())["records"]
                if r["start"] not in ALREADY_REGISTERED]
        self.assertEqual(sorted(rows), sorted(r["start"] for r in recs))
        owners = {0x3BCB350: "assets", 0x3BCBB10: "l1-shared", 0x3BCC710: "assets"}
        for r in recs:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["component"]), (r["end"], owners[r["start"]]))
            cur = w
            while cur["source"]["body_sha256"] != r["source_body_sha256"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["source"]["body_sha256"], r["source_body_sha256"])

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
