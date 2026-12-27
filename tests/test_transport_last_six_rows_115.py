"""RE-012 #3911: registry rows of 0x1505980, 0x17409d0, 0x4773ef0, 0x50df4c0, 0x4784130 and 0x480c6f0."""
import contextlib
import hashlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-transport-last-six-rows"
SPEC = importlib.util.spec_from_file_location("transport_last_six_rows", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

FUNCTION = ("target", "start", "end", "target_body_sha256")


class LastSixRows(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'offline.log', 'rows.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_bodies_fields_and_controls(self):
        node, rows = verify.Node(), verify.theirs()
        self.assertEqual(verify.summary(verify.compute(node, rows)), {
            "windows": 6, "raw_equal_bytes": 2475, "fields": 101, "read_from_115": {"0x4784130": [37, 400, 846]}, "derived_again_here": 54})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            verify.self_test(node, rows)
        self.assertIn("corruptions rejected", out.getvalue())

    def test_registry(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["start"]: w for w in registry["windows"] if w["target"] == "node115" and w["start"] in verify.WAVES}
        self.assertEqual(set(rows), set(verify.WAVES))
        for start, row in rows.items():
            self.assertTrue(chain.compare(row)["raw_equal"], hex(start))
            # Another packet may move the owner; the function must stay the same, and the replaced row had open fields.
            mine = chain.pinned(row, lambda w: w["evidence"] == verify.REL + "/rows.json", same=FUNCTION)
            self.assertTrue(mine["prior_candidate"]["relocations"], hex(start))


if __name__ == "__main__":
    unittest.main()
