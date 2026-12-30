import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-handler-placement-115"
spec = importlib.util.spec_from_file_location("handler_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch

RAW = b"x" * 16


class Image:
    def __init__(self, starts):
        self.fdes = {s: {"end": s + len(RAW)} for s in starts}

    def body(self, start, length):
        return RAW[:length]


class BestExact(unittest.TestCase):
    def test_equidistant_best_helper_refused(self):
        anchor = v.END + 1000
        starts = [anchor - 116, anchor + 116]
        with self.assertRaisesRegex(ValueError, "ambiguous nearest helper"):
            v.best(Image(starts), anchor, (RAW, []))

    def test_duplicate_helper_symbol_refused(self):
        raw = bytes(v.END - v.START)
        helper = {"compiler": {"symbol": "dup", "raw_hex": "00", "fields": []}}
        record = {"source_body_sha256": hashlib.sha256(raw).hexdigest(),
                  "relocations": [], "helpers": {"a": helper, "b": helper}}
        with tempfile.TemporaryDirectory() as d:
            packet = Path(d)
            (packet / "records.json").write_text(json.dumps({"records": [record]}))
            (packet / "central.hex").write_text(raw.hex())
            with patch.object(v, "HANDLER", packet):
                with self.assertRaisesRegex(ValueError, "duplicate helper symbol"):
                    v.inputs()


if __name__ == "__main__":
    unittest.main()
