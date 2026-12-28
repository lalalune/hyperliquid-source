"""Regression: duplicate census records must be refused, not silently ignored."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-trailing-row-destinations"
spec = importlib.util.spec_from_file_location("trailing_row_1834", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def peer(start):
    roles = sorted(set(v.ROLES) - {"normal", "describe"})
    return {"start": start, "relocations": [
        {"role": role, "base": 0x10000, "kind": 4, "addend": -4} for role in roles]}


class RecordsExact(unittest.TestCase):
    def test_duplicate_trigger_record_refused(self):
        docs = {"compiled.json": {"records": [peer(1000), peer(1000)]},
                "census.json": {"records": [peer(2000)]}}
        with tempfile.TemporaryDirectory() as d:
            shard = Path(d) / "research/byte-windows"
            shard.mkdir(parents=True)
            (shard / "fp-orderbook.json").write_text(json.dumps({"windows": [
                {"id": "node115-trailing-condition-5a20e80", "start": 3000}]}))
            with patch.object(v, "ROOT", Path(d)), \
                    patch.object(v, "pinned", lambda f, pins: json.dumps(docs[Path(f).name]).encode()):
                with self.assertRaisesRegex(ValueError, "trigger records"):
                    v.symbols({})


if __name__ == "__main__":
    unittest.main()
