import hashlib
import json
import runpy
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-string-pair-clone"


class StringPairClone115(unittest.TestCase):
    def test_exact_host_layouts_and_corruption(self):
        with patch.object(sys, "path", sys.path.copy()):
            replay = runpy.run_path(str(PACKET / "verify.py"))["packet_layout"]
        archived = (PACKET / "bodies.bin").read_bytes()
        fields = json.loads((PACKET / "records.json").read_text())["records"][0]["relocations"]
        # Measured signed displacements from the alternate linked harness in host-layout.log.
        other = bytearray(archived)
        for off, disp in ((40, 226060), (63, 226045), (118, 225990), (149, 225919),
                          (171, 225977), (179, 214297)):
            struct.pack_into("<i", other, off, disp)
        self.assertEqual(hashlib.sha256(other).hexdigest(),
                         "b677f1ca4daa92dcc1f43d2f773593908de2f7621a74a7c48e5b87d06f03a364")
        for body, addend in ((archived, 39164), (bytes(other), 39180)):
            live = [dict(f) for f in fields]
            live[2]["addend"] = addend
            self.assertEqual(replay(body, live), (archived, fields))
            for i in range(len(body)):
                bad = bytearray(body)
                bad[i] ^= 1
                with self.assertRaisesRegex(ValueError, "archived harness body"):
                    replay(bytes(bad), live)
            for wrong in (39164, 39180, 39196):
                if wrong != addend:
                    live[2]["addend"] = wrong
                    with self.assertRaises(ValueError):
                        replay(body, live)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "node 115 artifact not fetched")
    def test_verify_reproduces_records(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("PASS 1 window, 183 B", r.stdout)


if __name__ == "__main__":
    unittest.main()
