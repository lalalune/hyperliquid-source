"""Node #115 filtered L1Map keys (0x22b2120, 0x5aca0f0): unmatched same-extent candidates, rebuild when possible."""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from packet_files import packet_row  # noqa: E402
PACKET = ROOT / "research" / "work-items" / "RE-007-i3916-dex-registry-l1map-filter-keys"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from byte_progress import load_registry  # noqa: E402
from replaced_rows import packet_rows  # noqa: E402


def run(*args):
    return subprocess.run([sys.executable, str(PACKET / "verify.py"), *args], cwd=ROOT,
                          capture_output=True, text=True, check=False)


def can_rebuild():
    if not shutil.which("cargo"):
        return False
    probe = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return probe.returncode == 0 and probe.stdout.startswith("rustc 1.95.0 ")


class DexRegistryL1MapFilterKeys115Test(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())

    def test_committed_bodies_compare_with_target(self):
        proc = run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        total = len(self.doc["records"])
        self.assertIn(f"0/{total} complete FDEs relocation-qualified", proc.stdout)
        self.assertIn(f" {total} unmatched", proc.stdout)
        for record in self.doc["records"]:
            self.assertEqual(record["status"], "unmatched")
            self.assertEqual(record["built_bytes"], record["target_fde_bytes"])

    @unittest.skipUnless(can_rebuild(), "rustc 1.95.0 unavailable")
    def test_rebuild_is_identical(self):
        proc = run("--rebuild")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("rebuild identical", proc.stdout)

<<<<<<< HEAD
    def test_shard_windows_are_records(self):
        rows = {r["id"]: (r["start"], r["end"], r["component"]) for r in self.doc["records"]}
        # RE-007-node115-user-chain-collectors matched both functions and keeps these candidates.
        live = {w["id"]: w for w in load_registry(ROOT)["windows"] if w["id"] in rows}
        windows = [packet_row(w, PACKET.name) for w in live.values()]
        self.assertEqual(len(windows), len(rows))
        for window in windows:
            self.assertEqual((window["start"], window["end"], window["component"]), rows[window["id"]])
=======
    def test_registered_rows_are_records(self):
        rows = {r["start"]: (r["id"], r["end"], r["component"]) for r in self.doc["records"]}
        live = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] in rows]
        self.assertEqual({w["start"] for w in live}, set(rows))
        # RE-007-node115-user-chain-collectors matched both functions later and keeps these candidates.
        for window in packet_rows(ROOT, live, PACKET.name):
            self.assertEqual((window["id"], window["end"], window["component"]), rows[window["start"]])
>>>>>>> origin/main
            self.assertTrue(window["label"].startswith("unmatched same-extent candidate"))


if __name__ == "__main__":
    unittest.main()
