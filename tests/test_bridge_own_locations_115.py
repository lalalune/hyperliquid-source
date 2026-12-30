"""RE-011 #3917: the fifteen panic Locations in first-party files that matched bridge functions load."""
import contextlib
import hashlib
import io
import json
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-own-locations"
sys.path[:0] = [str(ROOT / "tools"), str(PACKET)]
import byte_progress  # noqa: E402


class BridgeOwnLocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = runpy.run_path(str(PACKET / "verify.py"))
        cls.doc = json.loads((PACKET / "locations.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-own-locations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiled.json', 'extract.py', 'locations.bin', 'locations.json', 'offline.log', 'placing.py', 'sources.py', 'texts.bin', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        compiled, given = json.loads((PACKET / "compiled.json").read_text()), self.tool["load"]()
        self.tool["check"](compiled, given)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.tool["self_test"](compiled, given)
        self.assertIn("corrupted inputs refused", out.getvalue())
        self.assertEqual(len(self.doc["records"]), 15)
        self.assertEqual(len(self.doc["functions"]), 11)

    def test_functions_and_locations_are_registered(self):
        registry = byte_progress.load_registry(ROOT)
        code = {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
        for f in self.doc["functions"]:
            row = code[int(f["start"], 16)]
            self.assertEqual(row["end"] - row["start"], f["size"])
        data = json.loads((ROOT / "research/data-windows.json").read_text())
        rows = list(data.get("data_windows", []))
        for shard in data["shards"]:
            rows += json.loads((ROOT / shard).read_text()).get("data_windows", [])
        known = {(w["address"], w["size"]): w["target_body_sha256"] for w in rows if w["target"] == "node115"}
        for r in self.doc["records"]:
            self.assertEqual(known[int(r["address"], 16), 24], r["target_body_sha256"], r["address"])


if __name__ == "__main__":
    unittest.main()
