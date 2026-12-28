"""RE-001 #3914. Second tracker loader, nested cleanups and operand controls."""
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-vote-loader-4d08d80"


class LoaderPair(unittest.TestCase):
    def test_replay(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "check.py")],
                                      cwd=ROOT, text=True)
        self.assertEqual(log, (PACKET / "replay.log").read_text())

    def test_registered_body(self):
        tool = ROOT / "research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py"
        log = subprocess.check_output([sys.executable, "-B", str(tool), str(PACKET), "--check"],
                                      cwd=ROOT, text=True)
        self.assertEqual(log, (PACKET / "offline.log").read_text().split("\n", 1)[1])

    def test_wrong_loader_and_inner_stride(self):
        v = runpy.run_path(str(PACKET / "check.py"))
        with self.assertRaisesRegex(ValueError, "direct edge"):
            v["direct"](v["uc"].load_target(), 0x515fb50, 0xd2, v["FIRST"])
        image = v["x"].load_image(expected=v["P"]["SHA"])
        # Shift by six instead of five in the digest map release.
        for start, path in v["HELPERS"].items():
            machine = v["Queue"](image)
            pair = path[5]
            addr = machine.read_code(pair, 150).index(b"\x48\xc1\xe6\x05")+pair+3
            probe = v["Queue"](image, {addr: 6})
            with self.assertRaisesRegex(ValueError, "nested releases"):
                probe.trial(start, 2, 3, 2, 2)
