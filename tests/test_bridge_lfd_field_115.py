"""RE-011 issue 3917: Bridge2 lfd field writer 0x44f9a70 rebuild."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402
from byte_progress import load_registry  # noqa: E402
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-lfd-field"


class BridgeLfdField115Tests(unittest.TestCase):
    def test_packet_replays(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, stdout=subprocess.PIPE, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), [1, 338, 318, 318])

    def test_archive_and_fresh_link_controls(self):
        spec = importlib.util.spec_from_file_location("bridge_lfd", PACKET / "verify.py")
        packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(packet)
        saved = (PACKET / "body.bin").read_bytes()
        want, _, _ = packet.target()
        report = json.loads((PACKET / "records.json").read_bytes())
        packet.check_archive(saved, saved, want, report)
        self.assertEqual(report, json.loads((PACKET / "records.json").read_bytes()))
        for field in packet.ROWS:
            offset = field["offset"]
            bad = bytearray(saved)
            bad[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "archived body digest"):
                packet.check_archive(bytes(bad), saved, want, report)
            bad = bytearray(saved)
            bad[offset - 1] ^= 1
            with self.assertRaisesRegex(ValueError, "fresh bytes outside linked fields"):
                packet.check_archive(saved, bytes(bad), want, report)

    def test_registry_rows(self):
        functions = json.loads((PACKET / "records.json").read_text())["functions"]
        # A later packet may have filled the fields; the row it replaced must be the one of this packet.
        registry = load_registry(ROOT)
        chain, evidence = ReplacedRows(ROOT, registry), str((PACKET / "records.json").relative_to(ROOT))
        ours = lambda w: w["evidence"] == evidence
        ids = {"node115-i3917-bridge-lfd-field-%x" % f["fde"]["start"] for f in functions.values()}
        held = [w for w in registry["windows"] if ours(w) or w["id"] in ids]
        rows = {(w["start"], w["end"]) for w in (chain.pinned(w, ours) for w in held)}
        self.assertEqual(rows, {(f["fde"]["start"], f["fde"]["end"]) for f in functions.values()})


if __name__ == "__main__":
    unittest.main()
