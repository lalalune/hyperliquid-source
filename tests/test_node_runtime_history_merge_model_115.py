"""RE-012 #3927. Differential compilation and recursive history payloads."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-i3927-history-merge-model"
V = runpy.run_path(str(PACKET / "verify.py"))


class HistoryMergeModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["x"].load_image()
        cls.objects = V["build"]()
        _, cls.models = V["compare"](cls.image, cls.objects)

    def test_compiled_merges(self):
        record = V["measure"](self.image)
        self.assertEqual(record, json.loads((PACKET / "records.json").read_bytes()))
        self.assertEqual((record["updates"], len(record["trees"]), len(record["empty"])), (90, 12, 6))
        self.assertEqual([(r["length"], r["model_length"], len(r["references"]))
                          for r in record["roots"]], [(969, 953, 16), (1302, 1259, 29)])
        for i, children, _, key, _, live, _ in record["trees"]:
            self.assertEqual(live, (i+1)*(children+1) if key else 0)

    def test_wrong_tree_binding(self):
        with patch.dict(V["PAIRS"], {"12insert_entry17h": (0x51ED5B0, 0x51F2460)}):
            with self.assertRaisesRegex(ValueError, "external references"):
                V["compare"](self.image, self.objects)

    def test_model_trim(self):
        for addr, offset in zip(V["MODEL"], (0x296, 0x407)):
            with self.subTest(addr=hex(addr)):
                code = bytearray(self.models[addr])
                self.assertEqual(code[offset], 31)
                code[offset] = 32
                worker = V["Replay"](self.image, {**self.models, addr: bytes(code)})
                with self.assertRaisesRegex(ValueError, "final ring"):
                    worker.update(30, 79, [61])

    def test_recursive_copy(self):
        for pc, expected, changed, role, error in (
            (0x522E746, 8, 16, 1, "weight"),
            (0x522E8D4, 8, 16, 1, "weight"),
            (0x522E817, 0x3c, 0x38, 1, "parent edge"),
            (0x521B68B, 0xe4, 0xe0, 0, "parent edge"),
            (0x521B768, 16, 12, 0, "validator key"),
        ):
            with self.subTest(pc=hex(pc)):
                self.assertEqual(self.image.blob[self.image.offset(pc)], expected)
                worker = V["Replay"](self.image, patches={pc: changed})
                with self.assertRaisesRegex(ValueError, error):
                    V["nested"](worker, role, 6, 10, 0)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-history-merge-model/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'model.rs', 'offline.log', 'records.json', 'verify.py'])
        files = {"README.md", "model.rs", "verify.py", "records.json", "offline.log"}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertIn(name, files)
            files.remove(name)
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertFalse(files)
