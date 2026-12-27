import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-dec25-production-watched"
TARGET = ROOT / "artifacts/node/115/hl-node"
BODIES = [(0x1565360, 0x156545F), (0x1568840, 0x156893F)]


def windows():
    registry = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = list(registry.get("windows", []))
    for shard in registry.get("shards", []):
        path = shard if isinstance(shard, str) else shard.get("path")
        out += json.loads((ROOT / path).read_text()).get("windows", [])
    return registry, out


class ProductionWatchedTests(unittest.TestCase):
    def test_manifest(self):
        rows = (PACKET / "MANIFEST.sha256").read_bytes().decode().splitlines()
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in rows if line.strip()}, {'research/work-items/RE-001-i3906-dec25-production-watched/README.md', 'research/work-items/RE-001-i3906-dec25-production-watched/rebuild.py', 'research/work-items/RE-001-i3906-dec25-production-watched/records.json', 'research/work-items/RE-001-i3906-dec25-production-watched/bodies.bin', 'research/work-items/RE-001-i3906-dec25-production-watched/offline.log', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/watch.rs', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/main.rs', 'research/work-items/RE-001-i3906-dec25-production-watched/harness/jem_shim.rs', 'research/byte-windows/fp-foundation-3906-dec25-production-watched.json', 'src/node115-base/src/production.rs', 'src/node115-base/tests/production_watched.rs', 'tests/test_foundation_i3906_dec25_production_watched_115.py'})
        for line in rows:
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), digest, rel)
        pinned = {line.split(None, 1)[1] for line in rows}
        self.assertIn("src/node115-base/src/production.rs", pinned)
        self.assertIn("src/node115-base/tests/production_watched.rs", pinned)

    def test_bodies_are_registered_once(self):
        registry, ws = windows()
        for start, end in BODIES:
            hits = [w for w in ws if isinstance(w.get("start"), int) and w["start"] < end and start < w.get("end", 0)]
            self.assertEqual([(w["id"], w["start"], w["end"]) for w in hits],
                             [(f"node115-foundation-3906-dec25-{start:x}", start, end)])
        rel = "research/work-items/RE-001-i3906-dec25-production-watched/"
        for name in ("bodies.bin", "records.json"):
            self.assertEqual(registry["evidence_sha256"][rel + name],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)
        recs = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(r["start"], r["end"], r["non_relocation_bytes"], len(r["relocations"])) for r in recs],
                         [(s, e, 223, 8) for s, e in BODIES])

    def test_source_and_harness_share_the_shape(self):
        src = (ROOT / "src/node115-base/src/production.rs").read_text()
        model = (PACKET / "harness/watch.rs").read_text()
        for text in (src, model):
            self.assertIn('"/tmp/zip_and_upload_ren".to_string()', text)
            self.assertIn("1800.0", text)
            self.assertIn(".into_iter().map(|w| w).collect()", text)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check_and_negatives(self):
        run = lambda f: subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), f],
                                       capture_output=True, text=True, check=True).stdout
        self.assertIn('CHECK OK: {"windows": 2, "bytes": 510, "relocations": 16}', run("--check"))
        neg = run("--negatives")
        self.assertEqual(neg.count("NEGATIVE"), 5)
        self.assertIn("NEGATIVE corrupted body rejected", neg)


if __name__ == "__main__":
    unittest.main()
