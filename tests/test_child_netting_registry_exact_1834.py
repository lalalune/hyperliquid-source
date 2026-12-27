"""Regression: duplicate registry helper rows must be refused."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-child-netting-placement"
spec = importlib.util.spec_from_file_location("child_netting_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

BODY = b"x" * 16
SHA = hashlib.sha256(BODY).hexdigest()


class Image:
    def __init__(self, starts):
        self.fdes = {s: {"end": s + 16} for s in starts}

    def body(self, start, length):
        return BODY[:length]


class RegistryExact(unittest.TestCase):
    def test_duplicate_helper_row_refused(self):
        ids = list(v.ROLES.values())
        starts = [0x10000, 0x20000, 0x30000, 0x40000]
        rows = [{"id": i, "start": s, "end": s + 16, "target_body_sha256": SHA}
                for i, s in zip(ids, starts)]
        # A stale duplicate of the first helper ahead of the checked row.
        rows.insert(0, {"id": ids[0], "start": 0x99000, "end": 0x99010,
                        "target_body_sha256": SHA})
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shard = root / "research/byte-windows"
            shard.mkdir(parents=True)
            (shard / "dep-rust-alloc-01.json").write_text(json.dumps({"windows": rows}))
            (shard / "dep-rust-alloc-02.json").write_text(json.dumps({"windows": []}))
            ledger = root / "RE-010-node115-child-netting"
            ledger.mkdir()
            (ledger / "records.json").write_text(json.dumps({"fdes": [
                {"start": "0x2bde720", "end": "0x2bde730", "sha256": SHA}]}))
            image = Image(starts + [0x2bde720])
            with patch.object(v, "ROOT", root), patch.object(v, "ITEMS", root):
                with self.assertRaisesRegex(ValueError, "duplicate registered helper"):
                    v.fixed_roles(image)


if __name__ == "__main__":
    unittest.main()
