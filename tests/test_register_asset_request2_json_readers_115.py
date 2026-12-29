"""RE-007 #3920: the committed bodies of the two RegisterAssetRequest2 JSON readers against node #115."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3920-register-asset-request2-json-readers-115"
SHARD = ROOT / "research/byte-windows/re-007-i3920-register-asset-request2-json-readers.json"

spec = importlib.util.spec_from_file_location("register_asset_request2_json", PKT / "verify.py")
verify = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = verify
spec.loader.exec_module(verify)


class RegisterAssetRequest2JsonReaders(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = verify.Image()
        cls.meta, cls.bodies, cls.facts = verify.check(cls.target)

    def test_manifest_and_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-register-asset-request2-json-readers-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/capture.rs', 'src/first.rs', 'src/main.rs', 'src/second.rs', 'src/stand_ins.rs', 'verify.py'])
        lines = (PKT / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 12)
        for line in lines:
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertNotIn("registry+", (PKT / "Cargo.lock").read_text())

    def test_both_readers_equal_outside_relocations(self):
        self.assertEqual([(f["start"], f["end"], f["length"]) for f in self.facts],
                         [(0x1F3DFB0, 0x1F3F217, 4711), (0x4061E10, 0x40630C4, 4788)])
        for f in self.facts:
            self.assertEqual(f["bytes_outside_relocations"] + 4 * f["relocations"], f["length"])
            self.assertEqual(len(f["named"]), 14)
            self.assertEqual(len(f["functions_called"]), 22)

    def test_named_callees_differ_between_images(self):
        first, second = (f["named"] for f in self.facts)
        self.assertEqual(sorted(first), sorted(second))
        self.assertFalse(set(first.values()) & set(second.values()))

    def test_controls_are_refused(self):
        self.assertEqual(len(verify.controls(self.target, self.meta, self.bodies)), 6)

    def test_registered_windows_name_these_records(self):
        windows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(windows), 2)
        for window, record in zip(windows, self.meta["records"]):
            self.assertEqual((window["id"], window["start"], window["end"]), (record["id"], record["start"], record["end"]))
            cur = window
            while cur["source"]["body_sha256"] != record["body_sha256"] and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["source"]["body_sha256"], record["body_sha256"])
            self.assertEqual(window["target_body_sha256"], record["target_body_sha256"])
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(ROOT)), index["shards"])
        for name in ("records.json", "bodies.bin"):
            path = PKT / name
            self.assertEqual(index["evidence_sha256"][str(path.relative_to(ROOT))], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_log_is_current(self):
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            old = sys.argv
            sys.argv = ["verify.py"]
            try:
                verify.main()
            finally:
                sys.argv = old
        self.assertEqual(out.getvalue(), (PKT / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
