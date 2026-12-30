"""RE-005 #3912. Replay the #115 writer from the actual Rust object and static ELF."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402
PKT = ROOT / "research/work-items/RE-005-i3912-multi-array"
# Several older independent research packets use the same module name.
with patch.dict(sys.modules), patch.object(sys, "path", sys.path.copy()):
    sys.modules.pop("relobj", None)
    spec = importlib.util.spec_from_file_location("multi_array_writer_115", PKT / "writer.py")
    writer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(writer)


class TestMultiArray115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = writer.unwind.load_target()
        cls.obj = (PKT / "writer.o").read_bytes()
        cls.body = (PKT / "writer.bin").read_bytes()
        cls.doc = json.loads((PKT / "comparison.json").read_bytes())
        cls.resolution = cls.doc["records"][0]["resolution"]

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_full_extent_and_source(self):
        body, result, proposal = writer.report(self.image, self.obj, self.resolution)
        self.assertEqual(body, self.body)
        self.assertEqual(writer.encode(result), (PKT / "comparison.json").read_bytes())
        row, = result["records"]
        self.assertEqual(row["comparison"]["raw_equal_bytes"], 1569)
        self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 1557)
        self.assertEqual(row["comparison"]["relocation_bytes"], 152)
        self.assertTrue(row["comparison"]["relocation_qualified"])
        self.assertFalse(row["comparison"]["raw_equal"])
        self.assertEqual([r["literal"] for r in row["object_symbols"] if "literal" in r],
                         ["signature_chain_id", "multi_sig_user", "signatures",
                          "UnvalidatedCollection", "outer_signer", "inner_custom_vec"])
        prior, record, old = writer.before()
        self.assertFalse(result["prior"]["comparison"]["relocation_qualified"])
        self.assertEqual([i for i in range(1709) if old[i] != body[i]],
                         record["differing_offsets_outside_relocations"])
        proposed, = proposal["windows"]
        self.assertEqual(proposed["prior_candidate"], prior)
        active = ROOT / "research/byte-windows/p06-multisig-hash-bytes.json"
        live, = json.loads(active.read_bytes())["windows"]
        self.assertIn(proposed, list(ReplacedRows(ROOT, {"evidence_sha256": {}}).chain(live)))
        self.assertEqual(proposed["id"], prior["id"])
        self.assertEqual((ROOT / proposed["source"]["path"]).read_bytes(), body)

    def test_no_mask_widening_or_placed_operands(self):
        _, body, fields, _, _ = writer.extract(self.obj)
        mask = set()
        for field in fields:
            self.assertEqual((field["width"], field["addend"]), (4, -4))
            start = field["offset"]
            self.assertEqual(body[start:start + 4], bytes(4))
            mask.update(range(start, start + 4))
        self.assertEqual(len(mask), 38 * 4)
        self.assertFalse(mask.intersection(range(0x183, 0x1f1)))
        self.corrupt(body, 0x183, "fixed-byte mismatch")
        self.corrupt(body, 0x24, "unplaced field")

    def corrupt(self, needle, offset, reason):
        self.assertEqual(self.obj.count(needle), 1)
        changed = bytearray(self.obj)
        changed[self.obj.index(needle) + offset] ^= 1
        with self.assertRaisesRegex(ValueError, reason):
            writer.report(self.image, bytes(changed), self.resolution)

    def test_data_literal(self):
        self.corrupt(b"multi_sig_user", 0, "literal mismatch")

    def test_cfi_and_landing_pad(self):
        frame = writer.extract(self.obj)[4]
        self.assertEqual(len(frame["sites"]), 6)
        self.corrupt(frame["cfa"][5:], 2, "CFI")
        self.corrupt(frame["lsda"], 10, "LSDA")

    def test_target_call_corruption_survives_mask_but_fails_referent(self):
        _, body, fields, symbols, _ = writer.extract(self.obj)
        old = writer.before()[1]["resolution"]
        changed = bytearray(self.image.body(writer.START, len(body)))
        changed[0x24] ^= 1
        self.assertTrue(writer.compare(body, changed, fields)["relocation_qualified"])
        with self.assertRaisesRegex(ValueError, "wrong destination"):
            writer.check_calls(self.image, changed, fields, symbols, self.resolution, old)

    def test_missing_or_overclaimed_referent(self):
        for outcome in ("stand-in", "registered"):
            changed = deepcopy(self.resolution)
            next(row for row in changed if row["outcome"] == outcome)["outcome"] = "equal"
            with self.assertRaisesRegex(ValueError, "classification"):
                writer.report(self.image, self.obj, changed)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            writer.report(self.image, self.obj, self.resolution[:-1])

    def test_manifest_and_local_dependencies(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-multi-array/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'build.sh', 'comparison.json', 'flow.py', 'offline.log', 'prior.json', 'src/lib.rs', 'src/tests.rs', 'writer.bin', 'writer.o', 'writer.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split("  ", 1)
            self.assertEqual(writer.digest((PKT / path).read_bytes()), digest, path)
        self.assertNotIn("registry+", (PKT / "Cargo.lock").read_text())
        self.assertEqual(writer.digest((writer.OLD / "src/tags.rs").read_bytes()),
                         "9692faecea5a3f676003c07722dcc6f57a87e02f78694f78ba0844a7238e3508")


if __name__ == "__main__":
    unittest.main()
