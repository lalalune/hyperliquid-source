"""Static regression checks for the #115 write-forwarder callback. MIT."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-send-raw-callback"


class SendRawCallbackTest(unittest.TestCase):
    def test_replay(self):
        output = subprocess.check_output(
            [sys.executable, "-B", PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("PASS 1023 B, 13 distinct destinations, 0 non-relocation diffs, "
                      "2 vtables, 16 corruptions rejected", output)

    def test_unplaced_windows(self):
        data = (PACKET / "bodies.bin").read_bytes()
        rows = json.loads((PACKET / "records.json").read_bytes())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        self.assertEqual([r["start"] for r in rows],
                         [0x16B3D20, 0x16B60B0, 0x16B85B0, 0x16BA1B0, 0x16BA380])
        self.assertEqual(sum(r["comparison"]["raw_equal_bytes"] for r in rows), 869)
        self.assertEqual(sum(len(r["call_sites"]) for r in rows), 19)
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        live = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
        own = 0
        for i, row in enumerate(rows):
            for rel in row["relocations"]:
                off = row["source_offset"] + rel["offset"]
                self.assertEqual(data[off:off+4], bytes(4))
            wins = [w for w in shard["windows"] if w["start"] == row["start"]]
            if not wins:
                # Registered elsewhere first (exact-copy registration); the packet's
                # window was dropped as overlapping. Same extent and target bytes.
                other, = [w for w in live if w["start"] < row["end"] and row["start"] < w["end"]]
                self.assertEqual((other["start"], other["end"], other["target_body_sha256"]),
                                 (row["start"], row["end"], row["target_body_sha256"]))
                continue
            win, = wins
            own += 1
            self.assertEqual(win["end"], row["end"])
            self.assertEqual(win["target_body_sha256"], row["target_body_sha256"])
            pkt_ev = str((PACKET / "records.json").relative_to(ROOT))
            orig = win
            while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["path"], str((PACKET / "bodies.bin").relative_to(ROOT)))
            self.assertEqual(orig["source"]["offset"], row["source_offset"])
            self.assertEqual(orig["relocations"], {
                "path": pkt_ev,
                "pointer": ["records", i, "relocations"]})
        self.assertGreater(own, 0)

    def test_evidence(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-send-raw-callback/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'callback.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rejected two captured Arcs", log)
        self.assertIn("rejected extra Arc across await at 0x16ba380 (296 B)", log)
