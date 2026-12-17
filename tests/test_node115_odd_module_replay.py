"""Rebind the #3929 offline regression cases to their original node #115 contexts."""
import csv
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
PACKET = ITEMS / "RE-001-node115-odd-module-replay"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
import elf_index
import fde_extents


def read_rows(path):
    with path.open(encoding="utf-8") as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


class ModuleReplay(unittest.TestCase):
    def test_target_contexts(self):
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), TARGET)
        sections = elf_index.sections(image)
        text = next(s for s in sections if s["name"] == ".text")
        _, frames = fde_extents.eh_frame_records(image, sections)
        bounds = {(f["start"], f["end"]) for f in frames}
        modules = read_rows(ITEMS / "RE-001-node115-progress-review-2026-12-13/modules.tsv")
        selected = [(i, m["path"]) for i, m in enumerate(sorted(modules, key=lambda m: m["path"]))
                    if i % 2 and (m["passed"] == "0" or m["mode"] in ("rustc", "unlocked"))]
        rows = read_rows(PACKET / "replay.tsv")
        self.assertEqual([(int(r["index"]), r["path"]) for r in rows], selected)
        for row in rows:
            with self.subTest(path=row["path"]):
                start, end = int(row["start_va"], 16), int(row["end_va"], 16)
                self.assertIn((start, end), bounds)
                self.assertLessEqual(text["address"], start)
                self.assertLessEqual(end, text["address"] + text["size"])
                offset = text["offset"] + start - text["address"]
                body = image[offset:offset + end - start]
                self.assertEqual(hashlib.sha256(body).hexdigest(), row["sha256"])
                self.assertTrue((ITEMS / row["packet"] / "README.md").is_file())
