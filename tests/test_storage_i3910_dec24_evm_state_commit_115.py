import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-dec24-evm-state-commit"
SHARD = ROOT / "research/byte-windows/fp-storage-3910-dec24-evm-state-commit.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
EXTENTS = [(0x38C3240, 0x38C3A91)]


class StorageEvmStateCommitTests(unittest.TestCase):
    def test_manifest_and_windows(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-dec24-evm-state-commit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/commit.rs', 'harness/jem_shim.rs', 'harness/main.rs', 'harness/state.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=2129, relocations=35))
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], EXTENTS)
        for window, record in zip(windows, rec["records"]):
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
            bounded = window["prior_candidate"]
            wave = bounded["prior_candidate"]
            orig = wave["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], record["source_body_sha256"])
            for item in (window, bounded, wave, orig):
                self.assertEqual([item[k] for k in ("id", "component", "start", "end", "target_body_sha256")],
                                 [orig[k] for k in ("id", "component", "start", "end", "target_body_sha256")])
                src = item["source"]
                data = (ROOT / src["path"]).read_bytes()[src["offset"]:][:src["length"]]
                self.assertEqual(len(data), 2129)
                self.assertEqual(hashlib.sha256(data).hexdigest(), src["body_sha256"])
            self.assertEqual(wave["relocations"]["pointer"], ["records", 24, "relocations"])
            partial = json.loads((ROOT / wave["evidence"]).read_bytes())["records"][24]
            self.assertEqual((partial["start"], len(partial["relocations"])), (window["start"], 29))
            self.assertEqual(bounded["relocations"]["pointer"], ["bounded_relocations"])
            bound = json.loads((ROOT / bounded["evidence"]).read_text())["bounded_relocations"]
            self.assertEqual([r["offset"] for r in bound], [0x7B7, 0x835])
            src = window["source"]
            self.assertNotIn("relocations", window)
            self.assertEqual(window["evidence"], "research/work-items/RE-009-i3910-evm34/records.json")
            proof = json.loads((ROOT / window["evidence"]).read_bytes())
            row, = [r for r in proof["records"] if r["start"] == window["start"]]
            self.assertEqual(row["offset"], src["offset"])
            self.assertEqual(row["prior_sha256"], bounded["source"]["body_sha256"])
            self.assertEqual([f["offset"] for f in row["fields"] if f["prior_open"]], [0x7B7, 0x835])
            self.assertEqual((len(row["fields"]), row["prior_equal"], row["raw_equal_bytes"]), (35, 2123, 2129))
            self.assertEqual(src["body_sha256"], record["target_body_sha256"])


    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_self_test(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("SELF-TEST OK: 8 bit controls", out)
        self.assertEqual(out.count("NEGATIVE"), 9)


if __name__ == "__main__":
    unittest.main()
