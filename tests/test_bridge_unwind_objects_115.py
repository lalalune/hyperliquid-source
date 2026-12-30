"""RE-011 #3917: unwind and exception records of bridge windows equal those of compiled objects; altered records are refused."""
import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-unwind-objects"
sys.path.insert(0, str(PACKET))
import ue


class BridgeUnwindObjects115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-unwind-objects/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'control.py', 'keep.py', 'objects.json', 'offline.log', 'records.json', 'sweep_objects.py', 'ue.py', 'unwinding_callee.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_check(self):
        done = subprocess.run([sys.executable, str(PACKET / "ue.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(done.stdout, (PACKET / "offline.log").read_text())

    def test_counts(self):
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(len(rows), 396)
        self.assertEqual(len({r["window"] for r in rows}), 396)
        new = [r for r in rows if r["re002_bulk"] is None]
        self.assertEqual((len(new), sum(r["size"] for r in new)), (158, 239576))
        self.assertTrue(all(all(r["equal"].values()) and not r["object"] for r in rows))
        odd = next(r for r in rows if r["start"] == "0x3f0e670")
        self.assertEqual(odd["objdir"], "deposit-decision-unwinding-callee")
        self.assertTrue(all(r["body_bytes_differing_outside_relocations"] == ue.KNOWN.get(r["start"], 0) for r in rows))

    def test_control(self):
        node = ue.Node()
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        r = next(x for x in rows if x["node"]["lsda"] and x["node"]["lsda"]["call_sites"])
        have = node.record(int(r["start"], 16), r["size"])
        self.assertEqual(have, r["node"])
        bad = copy.deepcopy(r["node"])
        bad["lsda"]["call_sites"][0][2] += 1
        self.assertNotEqual(have, bad)
        bad = copy.deepcopy(r["node"])
        bad["fde_instructions"] = bad["fde_instructions"][:-2] + "%02x" % (int(bad["fde_instructions"][-2:], 16) ^ 1)
        self.assertNotEqual(have, bad)


if __name__ == "__main__":
    unittest.main()
