"""#3927. Exercise the six remaining worker data extents and negative code results."""
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-runtime-worker-tables"


class WorkerTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probe = runpy.run_path(str(PACKET / "verify.py"))
        cls.builds = json.loads((PACKET / "compiler.json").read_bytes())
        cls.image = cls.probe["load_target"]()

    def test_replay(self):
        run = subprocess.run([sys.executable, "-B", PACKET / "verify.py"], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["controls"], dict(byte=192, moved=12, omitted=12, substituted=12))
        self.assertEqual({r["address"] for r in doc["tables"]},
                         {0x6447230, 0x64B8500, 0x64B8580, 0x64B8C40, 0x64B9188, 0x64B91A8})
        self.assertEqual({r[m]["address"]: r[m]["result"] for r in doc["tables"] for m in ("drop", "poll")
                          if r[m]["result"] != "matched"}, {
            0x5A3EDE0: "extent mismatch", 0x5A71040: "LSDA mismatch",
            0x5A5E290: "extent mismatch", 0x5A82670: "extent mismatch",
        })

    def test_short_storage_is_rejected(self):
        for role in ("listen", "follow"):
            bad = dict(self.builds)
            bad[role] = bad[role + "_short"]
            with self.assertRaises(ValueError):
                self.probe["compare"](self.image, bad)

    def test_crossed_poll_and_shifted_method(self):
        bad = copy.deepcopy(self.builds)
        bad["view"]["methods"][1] = bad["follow"]["methods"][1]
        with self.assertRaisesRegex(ValueError, "method extent"):
            self.probe["compare"](self.image, bad)
        bad = copy.deepcopy(self.builds)
        bad["status"]["methods"][1]["offset"] = 16
        with self.assertRaisesRegex(ValueError, "method slots"):
            self.probe["compare"](self.image, bad)

    def test_other_task_of_same_producer(self):
        for role, other in [("status", "listen"), ("view", "follow")]:
            _, _, _, _, parent, _, sites, _ = self.probe["CASES"][role]
            body = bytearray(self.image.body(parent, self.image.fdes[parent]["end"] - parent))
            at = sites[0]
            dest = self.probe["CASES"][other][0]
            body[at+3:at+7] = (dest - parent - at - 7).to_bytes(4, "little", signed=True)
            trace = self.probe["Trace"](self.image, {parent: bytes(body)})
            with self.assertRaisesRegex(ValueError, "expected lea"):
                self.probe["launch"](trace, role)

    def test_full_inventory_data_extents(self):
        run = subprocess.run([sys.executable, "-B", PACKET.parent / "RE-012-node115-node-runtime-vtable-closure/tables.py"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.splitlines()[:2],
                         ["Exact data windows 125 of 125 bytes 4384 of 4384", "Missing data windows"])


if __name__ == "__main__":
    unittest.main()
