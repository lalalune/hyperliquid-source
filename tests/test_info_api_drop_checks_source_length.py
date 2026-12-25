"""check_owner must pin the registry source length to the window extent.

The helper reads ``end - start`` bytes straight from bodies.bin, so a
registry row whose ``source.length`` is shorter (or longer) than the
window used to pass the cross-check even though consumers that slice by
``source.length`` would compare only part of the body.  Rows without a
length keep the previous behaviour (the extent is implied).
"""
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "info_api_drop_checks", ROOT / "tests" / "info_api_drop_checks.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

START, END, OFFSET = 0x1000, 0x1004, 2
BODY = b"ABCD"
DIGEST = hashlib.sha256(BODY).hexdigest()


class CheckOwnerSourceLengthTests(unittest.TestCase):
    def run_check(self, length_marker):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        work = root / "research" / "work-items"
        source_dir = work / "src-packet"
        source_dir.mkdir(parents=True)
        (source_dir / "bodies.bin").write_bytes(b"xx" + BODY + b"yy")
        (source_dir / "records.json").write_text(json.dumps({"records": [{
            "start": START, "end": END, "source_offset": OFFSET,
            "source_body_sha256": DIGEST, "relocations": [],
        }]}), encoding="utf-8")
        packet = root / "packet"
        packet.mkdir()
        (packet / "bodies.bin").write_bytes(b"z" + BODY)
        source = {"path": "research/work-items/src-packet/bodies.bin",
                  "offset": OFFSET, "encoding": "binary",
                  "body_sha256": DIGEST}
        if length_marker is not None:
            source["length"] = length_marker
        window = {
            "id": "owner", "target": "node115", "start": START, "end": END,
            "component": "info-api", "target_body_sha256": "t" * 64,
            "source": source,
            "evidence": "research/work-items/src-packet/records.json",
            "relocations": {
                "path": "research/work-items/src-packet/records.json",
                "pointer": ["records", 0, "relocations"]},
        }
        row = {"start": START, "end": END, "target_sha256": "t" * 64,
               "source_offset": 1, "source_body_sha256": DIGEST,
               "relocations": []}
        saved = (MOD.ROOT, MOD.WORK, MOD.windows)
        MOD.ROOT, MOD.WORK = root, work
        MOD.windows = lambda: [window]
        try:
            return MOD.check_owner(self, packet, row, "owner",
                                   "src-packet", OFFSET, 0)
        finally:
            MOD.ROOT, MOD.WORK, MOD.windows = saved

    def test_matching_length_passes(self):
        self.assertEqual(self.run_check(END - START)["id"], "owner")

    def test_absent_length_passes(self):
        self.assertEqual(self.run_check(None)["id"], "owner")

    def test_short_length_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.run_check(2)

    def test_long_length_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.run_check(END - START + 4)


if __name__ == "__main__":
    unittest.main()
