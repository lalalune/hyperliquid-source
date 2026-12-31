"""Regression: overlapping model slices in bodies.bin must be refused."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-lending-position-38e5d00"
spec = importlib.util.spec_from_file_location("evm_lending_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class LoadExact(unittest.TestCase):
    def test_overlapping_slices_refused(self):
        model = dict(address="0x38e5d00", source_offset=0, bytes=4,
                     body_sha256=hashlib.sha256(b"ABCD").hexdigest(),
                     fields=[], cfi="", lsda="", augmentation="")
        with tempfile.TemporaryDirectory() as d:
            here = Path(d)
            (here / "records.json").write_text(json.dumps({"models": [model, dict(model)]}))
            (here / "bodies.bin").write_bytes(b"ABCDEFGH")
            with patch.object(v, "HERE", here):
                with self.assertRaisesRegex(SystemExit, "source offset"):
                    v.load()


if __name__ == "__main__":
    unittest.main()
