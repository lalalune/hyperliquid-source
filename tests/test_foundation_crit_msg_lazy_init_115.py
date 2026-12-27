"""RE-015 (issue 3909): foundation crit_msg LazyLock unit initializer 0x150c010 in node 115."""
import contextlib
import hashlib
import importlib.util
import io
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-crit-msg-lazy-unit-init"
SPEC = importlib.util.spec_from_file_location("re015_crit_msg_lazy_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class CritMsgLazyInitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'functions.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'layout.py', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce(self):
        self.assertEqual(verify.analyze(), self.rec)
        f, = self.rec["functions"]
        self.assertEqual((f["start"], f["size"], f["relocation_qualified"]), ("0x150c010", 1, True))

    def test_node_layout(self):
        spec = importlib.util.spec_from_file_location("re015_crit_msg_layout", PACKET / "layout.py")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        out = buf.getvalue()
        self.assertIn("static 0x64efe38 .data: word0 RELATIVE -> 0x150c010 (first byte c3), once state 3", out)
        self.assertIn("base/src/crit_msg.rs", out)
        self.assertEqual(out.count("  force: "), 10)
        self.assertIn(out, (PACKET / "offline.log").read_text())

    def test_registered_once(self):
        rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                for w in json.loads(p.read_text())["windows"] if w["start"] == 0x150C010]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["end"], rows[0]["component"]), (0x150C011, "foundation"))


if __name__ == "__main__":
    unittest.main()
