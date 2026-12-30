"""Owners of six windows that only fees code reaches (issue 3913)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-004-node115-fee-owner-corrections-4"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def load_check():
    spec = importlib.util.spec_from_file_location("fee_owner_corrections_4", HERE / "check.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FeeOwnerCorrections4Test(unittest.TestCase):
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(HERE / "check.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("owners supported: 6", proc.stdout)

    def test_changed_facts_are_rejected(self):
        check = load_check()
        good = json.loads((HERE / "records.json").read_text())
        check.validate(good)
        for change in (
                lambda r: r["windows"][0].update(loads_type_name=False),
                lambda r: r["windows"][1]["callers"].pop(0),
                lambda r: r["windows"][3].update(own_key=None),
                lambda r: r["windows"][3]["writer_tracker_keys"].pop(),
                lambda r: r["windows"][4]["chain"][2]["callers"].append("0x1419300"),
                lambda r: r["windows"][5]["chain"].pop(),
                lambda r: r["windows"].pop()):
            bad = copy.deepcopy(good)
            change(bad)
            with self.assertRaises(ValueError):
                check.validate(bad)

    def test_registry_uses_these_owners(self):
        rows = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["target"] == "node115"}
        for rec in json.loads((HERE / "records.json").read_text())["windows"]:
            window = rows[int(rec["start"], 16)]
            self.assertEqual(window["end"] - window["start"], rec["bytes"])
            self.assertEqual(window["component"], rec["owner"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-fee-owner-corrections-4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'check.py', 'offline.log', 'records.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ")
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), want, name)


if __name__ == "__main__":
    unittest.main()
