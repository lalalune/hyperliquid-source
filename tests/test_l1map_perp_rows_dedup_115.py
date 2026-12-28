"""Static replay of RE-008-node115-l1map-perp-rows-dedup and its registry rows."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-l1map-perp-rows-dedup"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

EXTENTS = [(0x3D9A700, 0x3D9A9BB)]
ALREADY_REGISTERED = set()
OWNERS = dict([(0x3D9A700, "foundation")])


class L1MapPerpRowsDedup(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--static"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_records_zero_non_relocation_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], EXTENTS)
        for r in recs:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertTrue(r["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        # Each row as this packet registered it; a dependency wave may have filled its relocation fields since.
        rows = dict((w["start"], unfilled(w, DEPENDENCY_WAVES)) for w in byte_progress.load_registry(ROOT)["windows"]
                    if w["id"].startswith("node115-re008-perp-rows-dedup-"))
        recs = [r for r in json.loads((PACKET / "records.json").read_text())["records"]
                if r["start"] not in ALREADY_REGISTERED]
        self.assertEqual(sorted(rows), sorted(r["start"] for r in recs))
        for r in recs:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["component"], w["dependency"]), (r["end"], OWNERS[r["start"]], "rust-alloc"))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-l1map-perp-rows-dedup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'negatives.py', 'offline.log', 'probe.rs', 'records.json', 'register.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
