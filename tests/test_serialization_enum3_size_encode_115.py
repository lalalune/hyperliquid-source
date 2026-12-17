import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-enum3-size-encode"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class Enum3SizeEncode115(unittest.TestCase):
    def test_records_shape(self):
        rec = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(rec["total"], dict(windows=1, bytes=192, raw_equal_bytes=176, relocations=4))
        r = rec["records"][0]
        self.assertEqual((r["start"], r["end"]), (0x2e374e0, 0x2e375a0))
        self.assertEqual([d["registry_window"] for d in r["target_destinations"] if d["type"] == 4],
                         ["node115-w2-thinlto-29360e0"] * 2)
        self.assertEqual((PACKET / "bodies.bin").stat().st_size, 192)

    def test_registered_window(self):
        reg = byte_progress.load_registry(ROOT)
        rows = [w for w in reg["windows"]
                if w.get("target") == "node115" and w["start"] < 0x2e375a0 and 0x2e374e0 < w["end"]]
        self.assertEqual([w["id"] for w in rows], ["node115-fp-re005-enum3-size-encode-2e374e0"])
        self.assertIn("-Zinline-mir-hint-threshold=0", rows[0].get("toolchain_condition", ""))

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_data_destinations(self):
        out = subprocess.run([sys.executable, str(PACKET / "data_destinations.py")],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("z_forks/bincode-fork/src/enc/write.rs:78:9", out)
        self.assertIn("GOT 0x64df520: RELATIVE -> 0x1681da0", out)
        self.assertIn("node115-std-1681da0", out)

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_check(self):
        out = subprocess.run([sys.executable, str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CHECK OK", out)
        self.assertIn("192 B, 176 raw-equal, 4 relocation fields, 0 non-relocation diffs", out)


if __name__ == "__main__":
    unittest.main()
