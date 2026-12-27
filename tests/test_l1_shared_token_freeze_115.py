"""RE-010 #3914: node #115 token freeze-user toggle 0x3c4a580 rebuilds to the target bytes outside 7 relocation fields."""
import hashlib
import json
import runpy
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-token-freeze-identity"


class TokenFreezeIdentity115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [432, 404, 404])

    def test_registry_row(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        from packet_files import as_registered
        reg = load_registry(ROOT)
        # As this packet registered them; later packets only filled in relocation fields.
        reg["windows"] = as_registered(reg["windows"], PACKET.name)
        row, = [w for w in reg["windows"] if w["id"] == "node115-i3914-l1-shared-token-freeze-3c4a580"]
        self.assertEqual((row["start"], row["end"]), (0x3c4a580, 0x3c4a730))
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(len(records["relocations"]), 7)
        self.assertTrue(records["comparison"]["relocation_qualified"])
        self.assertEqual(records["comparison"]["equal_non_relocation_bytes"], 404)
        self.assertEqual(records["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual((row["target"], row["component"]), ("node115", "assets"))
        base = PACKET.relative_to(ROOT).as_posix()
        for name in ("body.bin", "records.json"):
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             reg["evidence_sha256"][f"{base}/{name}"])
        self.assertEqual(row["source"], {"path": f"{base}/body.bin", "encoding": "binary",
                                         "offset": 0, "length": 432,
                                         "body_sha256": records["source_body_sha256"]})
        self.assertEqual(row["evidence"], f"{base}/records.json")
        self.assertEqual(row["relocations"], {"path": row["evidence"], "pointer": ["relocations"]})

    def test_reject_unrecognized_layouts(self):
        check = runpy.run_path(str(PACKET / "verify.py"))["check_layout"]
        saved = (PACKET / "body.bin").read_bytes()
        check(saved, saved)
        for offset in (0, 0x48, 0x65, 0x88, 0xfa, 0x183, 0x1a6, 0x1ac):
            changed = bytearray(saved)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "unknown token freeze link layout|displacement drift"):
                check(changed, saved)
            with self.assertRaisesRegex(ValueError, "archived token freeze changed"):
                check(saved, changed)


if __name__ == "__main__":
    unittest.main()
