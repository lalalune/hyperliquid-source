"""RE-011 #3922. Check the retry graph and its cleanup witnesses."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest


BASE = Path(__file__).resolve().parents[1]
ITEM = BASE / "research/work-items/RE-011-i3922-simulation-retry"


class SimulationRetry(unittest.TestCase):
    def test_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-simulation-retry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'retry.rs', 'verify.py'])
        for line in (ITEM / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ITEM / name).read_bytes()).hexdigest(), digest)
        doc = json.loads((ITEM / "records.json").read_bytes())
        self.assertEqual([(r["start"], r["bytes"], r["raw_equal_bytes"], len(r["compiled_frame"]["sites"]))
                          for r in doc["records"][:2]], [(0x29ec970, 222, 182, 5), (0x29f0d70, 239, 215, 4)])
        retry = doc["retry"]
        self.assertEqual((retry["size"], retry["target_size"]), (1137, 1174))
        self.assertEqual(struct.unpack("<6Q", bytes.fromhex(retry["table"])), (17, 19, 18, 20, 21, 17))
        self.assertNotEqual(retry["table"], doc["controls"]["swapped_tags"])
        target = [dest for _, dest in doc["target_calls"]["edges"]]
        model = [field["reference"] for field in retry["fields"]]
        self.assertEqual(len(target), 22)
        self.assertEqual(target[4:6], [0x29f0370, 0x64df4a0])
        self.assertEqual(model, target[:4] + [target[5], target[4]] + target[6:])
        self.assertEqual(len(doc["records"]), 6)
        self.assertTrue(all(row["relocation_qualified"] for row in doc["records"]))

    def test_target(self):
        if not Path("artifacts/node/115/hl-node").is_file():
            self.skipTest("requires the pinned #115 ELF")
        result = subprocess.check_output([sys.executable, "-B", ITEM / "verify.py"], text=True)
        self.assertIn("verified 22 retry references, six gas tags and six cleanup witnesses", result)


if __name__ == "__main__":
    unittest.main()
