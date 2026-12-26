import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-route-release-shape"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

STARTS = (0x5B0A510, 0x5B0D4B0, 0x5B27940)


class RouteReleaseMatch115Tests(unittest.TestCase):
    def test_match_verify(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("match.json reproduces: True", r.stdout)
        self.assertEqual(r.stdout.count("unmasked equal True, placed equal True"), 3)

    def test_manifest(self):
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        names = set(rel for _d, rel in entries)
        self.assertEqual(names, {'README.md', 'compare.py', 'match.py', 'match.json', 'route-rebuilt.bin', 'treemap.py', 'controls.py', 'offline.log', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/src/main.rs', 'harness/src/lib.rs'})
        for digest, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_records(self):
        doc = json.loads((PACKET / "match.json").read_text())
        self.assertEqual(tuple(r["start"] for r in doc["records"]), STARTS)
        for r in doc["records"]:
            self.assertEqual((r["bytes"], r["rebuilt_bytes"], r["masked_bytes"]), (153, 153, 32))
            self.assertTrue(r["unmasked_equal"] and r["placed_equal"])
            self.assertEqual(r["fde_extent"], [r["start"], r["end"]])
        twin, canon = doc["records"][2], doc["records"][1]
        self.assertEqual([x["destination"] for x in twin["relocations"]],
                         [x["destination"] for x in canon["relocations"]])

    def test_negative_byte_flip(self):
        doc = json.loads((PACKET / "match.json").read_text())
        blob = (PACKET / "route-rebuilt.bin").read_bytes()
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = next(s for s in __import__("elf_index").sections(data) if s["name"] == ".text")
        r = doc["records"][0]
        tgt = data[text["offset"] + r["start"] - text["address"]:][:153]
        masked = set()
        for x in r["relocations"]:
            masked.update(range(x["offset"], x["offset"] + 4))
        body = bytearray(blob[r["source_offset"]:r["source_offset"] + 153])
        body[50] ^= 1
        self.assertNotIn(50, masked)
        self.assertFalse(all(body[i] == tgt[i] for i in range(153) if i not in masked))

    def test_registry_coverage(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        cov = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        rows = [w for w in cov["windows"] if w["start"] in STARTS and w["target"] == "node115"]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(w["relocation_qualified"] and w["component"] == "storage" for w in rows))
        self.assertEqual(sum(w["bytes"] for w in rows), 459)


if __name__ == "__main__":
    unittest.main()
