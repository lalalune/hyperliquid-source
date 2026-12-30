"""Checks for the RE-010-node115-action11-branch-layout negative packet."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-action11-branch-layout"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


class Action11BranchLayoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("action11_layout_verify", PACKET / "verify.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.blob = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def body(self, rec):
        return self.blob[rec["source_offset"]:rec["source_offset"] + rec["source_length"]]

    def check(self, rec, body, rels=None, copy=None):
        entry = self.mod.W2.load_entries()[(copy or rec["copy"], 11)]
        return self.mod.verify_wrapper(self.img, copy or rec["copy"], entry, rec["symbol"],
                                       body, rec["relocations"] if rels is None else rels)

    def test_manifest_and_fresh_rebuild(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-action11-branch-layout/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cfg-evidence.json', 'controls.log', 'offline.log', 'rebuilt.hex', 'records.json', 'relocation-review/README.md', 'relocation-review/replay.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        blob, doc, lines = self.mod.build_all(self.img)
        self.assertEqual(blob, self.blob)
        self.mod.verify_report((PACKET / "records.json").read_bytes(), doc)
        self.assertEqual("\n".join(lines) + "\n", (PACKET / "offline.log").read_text())

    def test_module_change_cannot_hide_a_partial(self):
        archived = (PACKET / "records.json").read_bytes()
        fresh = json.loads(archived)
        for row in fresh["records"]:
            for field in row["relocations"]:
                if field["offset"] in (1095, 2157):
                    field["symbol"] = field["symbol"].rsplit(".", 1)[0] + ".10626539269407320459"
        verify = self.mod.verify_report
        verify(archived, fresh)
        row = fresh["records"][1]
        for name, new in (("registered", True), ("relocation_qualified", True),
                          ("non_relocation_difference_offsets", [])):
            value, row[name] = row[name], new
            with self.assertRaises(ValueError):
                verify(archived, fresh)
            row[name] = value

    def test_partial_signature_and_corruption_controls(self):
        self.assertEqual([r["copy"] for r in self.doc["records"]], ["timed", "recording"])
        for rec in self.doc["records"]:
            self.assertEqual(rec["index"], 11)
            self.assertEqual(rec["size"], 2206)
            self.assertEqual(rec["non_relocation_difference_offsets"], self.mod.RESIDUAL)
            self.assertEqual(len(rec["relocations"]), 17)
            self.assertFalse(rec["relocation_qualified"])
            self.assertFalse(rec["registered"])
            self.check(rec, self.body(rec))
        rec = self.doc["records"][0]
        masked = {i for r in rec["relocations"] for i in range(r["offset"], r["offset"] + 4)}
        nonrel = next(i for i in range(1, rec["size"]) if i not in masked and i not in self.mod.RESIDUAL)
        for offset in (0, nonrel, self.mod.RESIDUAL[0]):
            bad = bytearray(self.body(rec))
            bad[offset] ^= 1
            with self.assertRaises(ValueError):
                self.check(rec, bytes(bad))
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), copy="recording")
        moved = [dict(r) for r in rec["relocations"]]
        moved[0]["offset"] += 1
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=moved)

    def test_link_callees_are_not_interchangeable(self):
        rec = self.doc["records"][0]
        changed = [dict(r) for r in rec["relocations"]]
        finalize = next(r for r in changed if "8boundary8finalize17h" in r["symbol"])
        finalize["symbol"] = finalize["symbol"].replace("8boundary8finalize17h", "main7request17h")
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=changed)
        missing = [r for r in rec["relocations"] if "main7request17h" not in r["symbol"]]
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=missing)

    def test_cfg_ties_and_not_registered(self):
        cfg = json.loads((PACKET / "cfg-evidence.json").read_text())
        rows = cfg["source_post_placement"]
        self.assertEqual([r["block"] for r in rows if r["residual"]], ["bb.6", "bb.23", "bb.34"])
        for row in rows:
            self.assertEqual(set(row["successors"].values()), {"0x40000000"})
        windows = {w["id"] for w in byte_progress.load_registry(ROOT)["windows"]}
        for rec in self.doc["records"]:
            self.assertNotIn(rec["id"], windows)


if __name__ == "__main__":
    unittest.main()
