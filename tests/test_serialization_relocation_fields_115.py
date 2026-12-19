import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-relocation-fields"
REL = "research/work-items/RE-005-node115-serialization-relocation-fields"


class SerializationRelocationFields115Tests(unittest.TestCase):
    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 6)
        for line in lines:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_placement_reproduces(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "place.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        self.assertIn("control: one flipped non-field byte rejected", out.stdout)
        self.assertIn("not placed: 0x2cf04a0 0x542bfd0 0x542c290 0x542efe0", out.stdout)

    def test_summary(self):
        c = json.loads((PACKET / "comparison.json").read_text())
        placed = [r for r in c["rows"] if r["placed"]]
        self.assertEqual((len(placed), sum(r["bytes"] for r in placed)), (80, 64678))
        self.assertFalse(any(k.startswith("BAD") for k in c["destination_classes"]))
        self.assertTrue(all(not r["predicted_refuted"] for r in placed))

    def test_registry_points_here(self):
        main = json.loads((ROOT / "research/byte-windows.json").read_text())
        for name in ("placed.bin", "comparison.json"):
            self.assertEqual(main["evidence_sha256"][f"{REL}/{name}"],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        windows = [w for w in main["windows"]]
        for shard in main["shards"]:
            windows += json.loads((ROOT / shard).read_text())["windows"]
        # RE-001-node115-exact-copy-registration may reuse a placed body for a copy
        # elsewhere; such a window cites its own differing.json, not this packet.
        here = [w for w in windows if w["source"]["path"] == f"{REL}/placed.bin"
                and w["evidence"] == f"{REL}/comparison.json"]
        copies = [w for w in windows if w["source"]["path"] == f"{REL}/placed.bin" and w not in here]
        for w in copies:
            self.assertTrue(w["id"].startswith(("node115-xcopy-", "node115-dcopy-")), w["id"])
            self.assertEqual(w["evidence"], "research/work-items/RE-001-node115-exact-copy-registration/differing.json"
                             if w["id"].startswith("node115-dcopy-") else
                             "research/work-items/RE-001-node115-exact-copy-registration/strict.json")
        self.assertEqual(len(here), 80)
        for w in here:
            self.assertNotIn("relocations", w)
            self.assertEqual(w["component"], "serialization")
            self.assertIn("relocations", w["prior_candidate"])


if __name__ == "__main__":
    unittest.main()
