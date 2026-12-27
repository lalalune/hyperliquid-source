"""Static replay of RE-008-i3928-l1map-extend-from-iter-115 and its registry rows."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-l1map-extend-from-iter-115"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


# Extents registered by another window while this packet waited to be pushed (see README).
ALREADY_REGISTERED = {0x3C6D480, 0x3C6D620, 0x3C6D7B0, 0x3C6D940}


class L1MapExtendFromIter(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--static"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_records_zero_non_relocation_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs],
                         [(0x3C6D480, 0x3C6D61C), (0x3C6D620, 0x3C6D7A5), (0x3C6D7B0, 0x3C6D93A), (0x3C6D940, 0x3C6DABB)])
        for r in recs:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertTrue(r["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        rows = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-i3928-l1map-extend-from-iter-")}
        recs = [r for r in json.loads((PACKET / "records.json").read_text())["records"]
                if r["start"] not in ALREADY_REGISTERED]
        self.assertEqual(sorted(rows), sorted(r["start"] for r in recs))
        owners = {0x3C6D480: "exchange", 0x3C6D620: "risk", 0x3C6D7B0: "risk", 0x3C6D940: "assets"}
        for r in recs:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["component"]), (r["end"], owners[r["start"]]))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
