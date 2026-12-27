import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3924-layout-cross-checks"
spec = importlib.util.spec_from_file_location("layout_cross_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import json
import tempfile
import unittest
from unittest.mock import patch


class Image:
    secs = {".rodata": {"address": 0, "offset": 0, "size": 0}}
    data = b""


class TablesExact(unittest.TestCase):
    def test_duplicate_table_start_refused(self):
        refs = [{"offset": o, "addend": o} for o in range(0, 56, 4)]
        rows = [{"start": 0x1000, "jump_tables": {"relocations": refs}},
                {"start": 0x1000, "jump_tables": {"relocations": refs}}]
        with tempfile.TemporaryDirectory() as d:
            packet = Path(d) / "RE-010-i3924-ad23-l1vote"
            packet.mkdir(parents=True)
            (packet / "records.json").write_text(json.dumps({"records": rows}))
            found = iter([0x2000, 0x3000])
            with patch.object(v, "ITEMS", Path(d)), \
                    patch.object(v, "table_in", lambda *a: next(found)):
                with self.assertRaisesRegex(ValueError, "duplicate table start"):
                    v.tables(Image())


if __name__ == "__main__":
    unittest.main()
