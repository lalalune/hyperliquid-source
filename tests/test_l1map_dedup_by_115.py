"""Static replay of RE-008-i3928-l1map-dedup-by-115 and its registry rows."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-l1map-dedup-by-115"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

EXTENTS = [(0x3D98E30, 0x3D98FF5), (0x3D9B280, 0x3D9B3E5), (0x3D99FF0, 0x3D9A112), (0x3D992B0, 0x3D995B6)]
# 0x3d99ff0 was registered first by node115-i3912-l1map-par-dedup-3d99ff0 (rust-alloc lane); compared here, not credited.
ALREADY_REGISTERED = {0x3D99FF0, 0x3D9B280}
OWNERS = dict([(0x3D98E30, "risk"), (0x3D9B280, "exchange"), (0x3D99FF0, "risk"), (0x3D992B0, "assets")])


class L1MapDedupBy(unittest.TestCase):
    def test_static_verify(self):
        res = subprocess.run([sys.executable, str(PACKET / "verify.py"), "--static"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_records_zero_non_relocation_diffs(self):
        recs = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual([(r["start"], r["end"]) for r in recs], EXTENTS)
        for r in recs:
            self.assertEqual(r["comparison"]["non_relocation_difference_offsets"], [])
            self.assertTrue(r["comparison"]["relocation_qualified"])

    def test_registry_rows(self):
        # The rows as this packet registered them, under any rust-alloc relocation fill wave.
        rows = dict((w["start"], unfilled(w, DEPENDENCY_WAVES)) for w in byte_progress.load_registry(ROOT)["windows"]
                    if w["id"].startswith("node115-i3928-l1map-dedup-by-"))
        recs = [r for r in json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
                if r["start"] not in ALREADY_REGISTERED]
        self.assertEqual(sorted(rows), sorted(r["start"] for r in recs))
        for r in recs:
            w = rows[r["start"]]
            self.assertEqual((w["end"], w["component"], w["dependency"]), (r["end"], OWNERS[r["start"]], "rust-alloc"))
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
