"""RE-015 (issue 3909): futures-task noop_waker noop / noop_clone in node 115, relocation-qualified rebuild."""
import contextlib
import hashlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-futures-noop-waker"
SPEC = importlib.util.spec_from_file_location("re015_futures_noop_waker_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
RETS = [0x15B5C10, 0x16B3B50, 0x2B92C00]


class FuturesNoopWakerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'functions.json', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/src/main.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py', 'vtables.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)

    def test_all_relocation_qualified(self):
        self.assertEqual(len(self.rec["functions"]), 6)
        for f in self.rec["functions"]:
            self.assertTrue(f["relocation_qualified"], f["start"])
            self.assertTrue(all(o["equal"] for o in f["operands"]), f["start"])

    def test_vtables(self):
        spec = importlib.util.spec_from_file_location("re015_noop_vtables", PACKET / "vtables.py")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        rets = sorted(int(line.split()[2], 16) for line in buf.getvalue().splitlines())
        self.assertEqual(rets, RETS)

    def test_registered_once(self):
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text())["windows"] if w["start"] in RETS]
        self.assertEqual(sorted(w["start"] for w in rows), RETS)
        for w in rows:
            self.assertEqual((w["end"] - w["start"], w["dependency"]), (1, "vendored-crates"))


if __name__ == "__main__":
    unittest.main()
