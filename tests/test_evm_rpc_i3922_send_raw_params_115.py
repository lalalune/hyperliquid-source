"""#3922 named request parser regression controls. MIT."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-send-raw-params"


class NamedArgumentTest(unittest.TestCase):
    def test_static_replay(self):
        output = subprocess.check_output(
            [sys.executable, "-B", PACKET / "verify.py", "--self-test"], text=True)
        self.assertIn("343 B raw=324 0 non-relocation diffs, 5 destinations, 5 LSDA rows", output)
        self.assertIn("no visitor credit", output)

    def test_wrapper_only(self):
        row, = json.loads((PACKET / "records.json").read_bytes())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_bytes())
        win, = [w for w in shard["windows"] if w["start"] == 0x16FFB20]
        self.assertEqual(win["end"], 0x16FFC77)
        self.assertEqual(win["dependency_identity"], "vendored-crates:serde_json")
        pkt_ev = str((PACKET / "records.json").relative_to(ROOT))
        orig = win
        while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                         (win["start"], win["end"], win["target_body_sha256"]))
        self.assertEqual(orig["source"]["path"], str((PACKET / "bodies.bin").relative_to(ROOT)))
        self.assertEqual(orig["relocations"], {
            "path": pkt_ev,
            "pointer": ["records", 0, "relocations"]})
        self.assertEqual(row["literals"], {"field": "bytes", "description": "struct ParamsObject with 1 element"})
        data = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(data), 343)
        for rel in row["relocations"]:
            self.assertEqual(data[rel["offset"]:rel["offset"]+4], bytes(4))

    def test_manifest_and_control(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-send-raw-params/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'params.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want)
        log = (PACKET / "offline.log").read_text()
        self.assertIn("rejected payload field despite identical wrapper bytes", log)
