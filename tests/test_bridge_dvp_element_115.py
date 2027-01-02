"""RE-011 issue 3917: Bridge2 dvp element writer 0x41abee0 rebuild."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-dvp-element"


class BridgeDvpElement115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, stdout=subprocess.PIPE, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1, 1314, 1234, 1234])

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["functions"]
        rows = {(w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                if w["evidence"] == str((PACKET / "records.json").relative_to(ROOT))}
        self.assertEqual(rows, {(f["fde"]["start"], f["fde"]["end"]) for f in functions.values()})


if __name__ == "__main__":
    unittest.main()
