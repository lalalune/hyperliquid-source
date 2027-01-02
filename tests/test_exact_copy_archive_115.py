"""Archived #115 copy comparisons must keep pointing at their own record and compiled body."""
import copy
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-exact-copy-archive"
spec = importlib.util.spec_from_file_location("exact_copy_archive", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class ExactCopyArchive(unittest.TestCase):
    def test_archive_and_live_pointers(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PACKET / "offline.log").read_text(encoding='utf-8'))

    def test_wrong_body_and_missing_relocation_are_refused(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        blob = (PACKET / "bodies.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        changed = bytes([blob[0] ^ 1]) + blob[1:]
        with self.assertRaisesRegex(ValueError, "input digest"):
            packet.check(node, changed, doc)
        bad = dict(copy.deepcopy(doc), bodies_sha256=packet.sha(changed))
        bad["records"][0]["source_body_sha256"] = packet.sha(changed[:doc["records"][0]["end"] - doc["records"][0]["start"]])
        with self.assertRaisesRegex(ValueError, "comparison"):
            packet.check(node, changed, bad)
        bad = copy.deepcopy(doc)
        bad["records"][0]["relocations"].pop()
        with self.assertRaisesRegex(ValueError, "comparison"):
            packet.check(node, blob, bad)
        # Records 18 to 20 once had the relocation rows of a record for another body, whose call was already linked.
        bad = copy.deepcopy(doc)
        row, = [r for r in bad["records"] if r["id"] == "node115-xcopy-43bdc90"]
        row["relocations"][0]["filled_in_source"] = True
        with self.assertRaisesRegex(ValueError, "43bdc90: empty field marked filled_in_source"):
            packet.check(node, blob, bad)

    def test_moved_record_or_body_is_reported(self):
        body = b"\x90" * 4
        path = packet.LIVE + "strict.json"
        row = dict(start=16, end=20, relocations=dict(path=path, pointer=["records", 1, "relocations"]),
                   source=dict(path="b", encoding="binary", offset=0, body_sha256=packet.sha(body)))
        registry = dict(windows=[dict(id="w", prior_candidate=dict(prior_candidate=row))])
        good = [dict(start=s, end=s + 4, source_body_sha256=packet.sha(body)) for s in (0, 16)]
        other = [good[0], dict(good[1], source_body_sha256=packet.sha(b"\x91" * 4))]
        self.assertEqual(packet.stale(registry, lambda _: good, lambda _: body), [])
        self.assertEqual(packet.stale(registry, lambda _: good[::-1], lambda _: body), ["w"])
        self.assertEqual(packet.stale(registry, lambda _: good[:1], lambda _: body), ["w"])
        self.assertEqual(packet.stale(registry, lambda _: other, lambda _: body), ["w"])
        self.assertEqual(packet.stale(registry, lambda _: good, lambda _: b"\x91" * 4), ["w"])


if __name__ == "__main__":
    unittest.main()
