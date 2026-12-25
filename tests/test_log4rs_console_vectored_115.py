"""Controls for the #115 log4rs console WriterLock write_all_vectored comparison (issue #11390)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-log4rs-console-vectored"


class Log4rsConsoleVectoredTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("log4rs_console_vectored", PACKET / "census.py")
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual(self.m.verify(self.doc, self.blob), dict(fdes=5, bytes=1569, raw_equal_bytes=1433))

    def test_changed_code_symbol_extent_or_mask_is_rejected(self):
        for index, row in enumerate(self.doc["records"]):
            masked = set(f["offset"] + i for f in row["relocations"] for i in range(4))
            at = row["source_offset"] + next(i for i in range(row["end"] - row["start"]) if i not in masked)
            blob = bytearray(self.blob)
            blob[at] ^= 1
            doc = copy.deepcopy(self.doc)
            doc["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
            size = row["end"] - row["start"]
            doc["records"][index]["source_body_sha256"] = hashlib.sha256(blob[row["source_offset"]:][:size]).hexdigest()
            with self.assertRaises(ValueError):
                self.m.verify(doc, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].append(dict(offset=0, width=4, kind=2, addend=-4)), lambda r: r.update(symbol="other")):
            doc = copy.deepcopy(self.doc)
            edit(doc["records"][0])
            with self.assertRaises(ValueError):
                self.m.verify(doc, self.blob)

    def test_vtable_and_got_slot_are_checked(self):
        slots = dict(self.m.VTABLE_SLOTS)
        for name, value, message in (
                ("VTABLE_SLOTS", dict(list(slots.items()) + [(0x64950E0, 0x4746210)]), "vtable"),
                ("WRITE", self.m.WRITE + 16, "GOT slot"),
                ("DROP_ERROR", self.m.DROP_ERROR + 16, "io::Error drop"),
                ("PARSER_NEXT", self.m.WRITE, "Parser::next"),
                ("BUILD_LOSSY", self.m.WRITE, "build_lossy"),
                ("CONFIG_TABLE", self.m.CONFIG_TABLE + 4, "ConfigError")):
            keep = getattr(self.m, name)
            setattr(self.m, name, value)
            try:
                with self.assertRaisesRegex(ValueError, message):
                    self.m.verify(self.doc, self.blob)
            finally:
                setattr(self.m, name, keep)

    def test_registry_rows(self):
        live = dict((w["id"], w) for w in self.m.join.load_registry(ROOT)["windows"])
        rows = [w for w in self.m.windows(self.doc) if w["id"] in live]
        self.assertGreater(len(rows), 0)
        for w in rows:
            self.assertEqual(live[w["id"]], w)


if __name__ == "__main__":
    unittest.main()
