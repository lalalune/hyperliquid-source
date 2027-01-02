"""RE-010 #3912. Static checks of the three node #115 error converters."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3912-action-reply-converters"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
SPEC = importlib.util.spec_from_file_location("reply_converters", HERE / "check.py")
c = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(c)


class ReplyConverters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = c.image(ROOT / c.prior.TARGET_REL, node=True)
        cls.reg = {w["start"]: w for w in as_registered(c.load_registry(ROOT)["windows"], HERE.name) if w["target"] == "node115"}
        cls.rust = json.loads((HERE / "rust.json").read_bytes())
        cls.report = c.analyze(cls.rust, cls.e, cls.reg)

    def test_linked_copies(self):
        self.assertEqual(c.encode(self.report), (HERE / "comparison.json").read_bytes())
        other = json.loads((HERE / "second.json").read_bytes())
        c.crosscheck(self.rust, other)
        again = c.analyze(other, self.e, self.reg)
        for fn, row, repeat in zip(c.COPIES, self.report["copies"], again["copies"], strict=True):
            self.assertEqual(row["layout"], repeat["layout"])
            self.assertEqual(len(row["checks"]), 10)
            self.assertEqual(row["checks"]["describe"]["start"], fn)
            self.assertEqual(row["checks"]["describe"]["comparison"]["equal_non_relocation_bytes"], 490)
            self.assertEqual([r["end"] - r["start"] for r in row["allocation"]], [142, 233])
            self.assertNotEqual(row["layout"]["writer_table"], row["layout"]["nested_table"])

    def test_misdirected_vtable_entries(self):
        for row in self.report["copies"]:
            layout = row["layout"]
            fn = layout["methods"]["describe"]
            for table in ("writer_table", "nested_table"):
                base = layout[table]
                with self.subTest(fn=hex(fn), table=table), patch.dict(
                    self.e.relative, {base + 24: self.e.relative[base + 32]}
                ), self.assertRaisesRegex(ValueError, "write_str FDE"):
                    c.graph(self.e, fn)
            with patch.dict(self.e.relative, {layout["debug_table"] + 24: layout["methods"]["drop"]}):
                with self.assertRaisesRegex(ValueError, "debug FDE"):
                    c.graph(self.e, fn)

    def test_table_and_unwind_corruption(self):
        for fn in c.COPIES:
            fields = c.operands(self.e.read(fn, 586), fn)
            for va, expected in [(fields[26] + 417*4, "jumps"),
                                 (self.e.frames[fn]["lsda"] + 6, "lsda")]:
                read = self.e.read

                def flipped(addr, size):
                    b = bytearray(read(addr, size))
                    if addr <= va < addr + size:
                        b[va-addr] ^= 1
                    return bytes(b)

                with self.subTest(fn=hex(fn), address=hex(va)), patch.object(
                    self.e, "read", flipped
                ), self.assertRaisesRegex(ValueError, expected):
                    c.analyze(self.rust, self.e, self.reg)

    def test_only_new_converters_registered(self):
        path = str(HERE.relative_to(ROOT))
        rows = {}
        for va, w in self.reg.items():
            cur = w
            while cur and cur.get("evidence") != path + "/comparison.json":
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                rows[va] = cur
        self.assertEqual(set(rows), set(c.prior.TWINS))
        body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        self.assertEqual(body.hex(), self.rust["sources"]["describe"]["body"])
        for va, row in rows.items():
            self.assertEqual((row["end"], row["component"]), (va+586, "action-wire"))
            self.assertEqual(row["source"]["body_sha256"], c.sha(body))
            self.assertEqual(row["target_body_sha256"], c.sha(self.e.read(va, 586)))
            self.assertEqual(row["relocations"], dict(path=path + "/rust.json",
                                                      pointer=["sources", "describe", "relocations"]))


if __name__ == "__main__":
    unittest.main()
