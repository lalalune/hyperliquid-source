"""RE-001 #3906 table layout, corruption and placement checks."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-001-i3906-foundation-lazy-tables"
PROBE = runpy.run_path(str(P / "replay.py"))
DOC = json.loads((P / "records.json").read_text(encoding='utf-8'))
ROWS = {key: value["compiled"] for key, value in DOC["tables"].items()}


class LazyTables(unittest.TestCase):
    def test_node_and_file_bytes(self):
        self.assertEqual(PROBE["verify"](ROWS), (DOC, (P / "cells.bin").read_bytes()))

    def test_table_extent_and_state(self):
        for name, row in ROWS.items():
            for changed in (row["raw"][:-2], row["raw"][:-16] + "02" + "00" * 7):
                bad = deepcopy(ROWS)
                bad[name]["raw"] = changed
                with self.assertRaisesRegex(ValueError, name):
                    PROBE["verify"](bad)

    def test_wrong_callback(self):
        bad = deepcopy(ROWS)
        bad["ORDER"] = bad["COUNTERS"]
        with self.assertRaisesRegex(ValueError, "shared initializer"):
            PROBE["verify"](bad)

    def test_every_callback_byte(self):
        for name, row in ROWS.items():
            original = bytes.fromhex(row["code"])
            digest = DOC["tables"][name]["placed_sha256"]
            for i in range(len(original)):
                changed = bytearray(original)
                changed[i] ^= 1
                try:
                    placed = PROBE["place"](name, dict(row, code=changed.hex()))
                except ValueError:
                    continue
                self.assertNotEqual(hashlib.sha256(placed).hexdigest(), digest, (name, i))

    def test_missing_field_and_wrong_offset(self):
        for name, row in ROWS.items():
            for i in range(len(row["fields"])):
                bad = deepcopy(row)
                bad["fields"][i][0] += 1
                with self.assertRaisesRegex(ValueError, "shim fields"):
                    PROBE["place"](name, bad)
                bad["fields"].pop(i)
                with self.assertRaisesRegex(ValueError, "shim fields"):
                    PROBE["place"](name, bad)

    def test_shard_and_relocation_destinations(self):
        shard = ROOT / "research/data-windows/foundation-lazy-tables.json"
        windows = json.loads(shard.read_text(encoding='utf-8'))["data_windows"]
        self.assertEqual(len(windows), 4)
        self.assertEqual(sum(w["size"] for w in windows), 208)
        targets = {}
        for item in windows:
            ref = item["relocations"]
            obj = json.loads((ROOT / ref["path"]).read_text(encoding='utf-8'))
            for key in ref["pointer"]:
                obj = obj[key]
            self.assertEqual(len(obj), 1)
            targets[item["address"]] = obj[0]["addend"]
        self.assertEqual(targets, {0x64F00B0: 0x154D2A0, 0x64F0130: 0x154D220,
                                   0x64F0160: 0x154D220, 0x64F01E0: 0x1570BD0})
