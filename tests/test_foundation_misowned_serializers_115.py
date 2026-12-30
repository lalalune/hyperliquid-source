"""RE-001 issue 3906: foundation-registered serializers of assets and staking types moved to their owners."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-misowned-serializers"
SPEC = importlib.util.spec_from_file_location("foundation_misowned_serializers", PACKET / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class MisownedSerializers115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-misowned-serializers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'moves.tsv', 'offline.log', 'review.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_moved_windows_at_owner(self):
        where = verify.registry()
        rows = list(csv.DictReader((PACKET / "moves.tsv").open(), delimiter="\t"))
        self.assertEqual(len(rows), 11)
        self.assertEqual(sum(int(r["size"]) for r in rows), 8994)
        for r in rows:
            path, w = where[r["window_id"]]
            self.assertEqual(w["component"], r["to"], r["window_id"])
            self.assertEqual(hex(w["start"]), r["start_va"])

    def test_keys_loaded_and_negative_control(self):
        node = verify.Node()
        texts, imms = node.lea_texts(0x3be6b90, 669)
        self.assertTrue(any(t.startswith(b"initial_round") for t in texts))
        texts, imms = node.lea_texts(0x2928940, 968)
        self.assertTrue(any(t.startswith(b"testrstea") for t in texts))
        self.assertFalse(any(t.startswith(b"initial_round") for t in texts))
        texts, imms = node.lea_texts(0x2928fd0, 1043)
        self.assertIn(b"te", imms)
        self.assertIn(b"tr", imms)

    def test_review_verdicts(self):
        rows = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))
        self.assertEqual({r["verdict"] for r in rows}, {"at its owner"})


if __name__ == "__main__":
    unittest.main()
