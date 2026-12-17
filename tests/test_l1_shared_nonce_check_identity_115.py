"""RE-010 #3914: node #115 nonce admission check 0x4228080 rebuilds to the target bytes outside two call fields."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-nonce-check-identity"


class NonceCheckIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        result = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(result, [["check", 649, 641, False], ["search", 272, 272, True], ["fold", 812, 796, False]])

    def test_wrapper_packet_replays(self):
        wrapper = ROOT / "research/work-items/RE-010-node115-nonce-admit-wrapper-identity"
        out = subprocess.run([sys.executable, "-B", str(wrapper / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [616, 576, 576])

    def test_registry_rows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = dict((w["id"], w) for w in reg["windows"] if w["id"].startswith("node115-i3914-l1-shared-nonce-"))
        self.assertEqual(sorted((w["start"], w["end"], w.get("dependency")) for w in rows.values()),
                         [(0x4228080, 0x4228309, None), (0x4228310, 0x4228578, None), (0x450c430, 0x450c75c, "rust-alloc"),
                          (0x4551530, 0x4551640, "rust-alloc")])
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual([[r["target_va"] for r in w["relocations"]] for w in records["windows"]],
                         [["0x4551530", "0x450c430"], [], ["0x35bd8a0", "0x4555f40", "0x35bd8a0", "0x4555f40"]])


if __name__ == "__main__":
    unittest.main()
