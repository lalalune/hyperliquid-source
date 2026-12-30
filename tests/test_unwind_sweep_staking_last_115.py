"""RE-002-i11364-unwind-sweep-staking-last: verdicts and data objects follow from compiled records, and changed records are refused."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-staking-last"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_staking_last_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepStakingLast115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target, cls.node = mod.uc.load_target(), mod.data.Node()
        cls.rel = cls.node.relocations()
        cls.doc, cls.blob = json.loads((PACKET / "records.json").read_text()), (PACKET / "data.bin").read_bytes()

    def test_manifest(self):
        listed = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-staking-last/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'compiled.jsonl', 'data.bin', 'offline.log', 'records.json', 'results.json', 'results.tsv', 'verify.py'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verdicts_follow_from_the_compiled_records(self):
        self.assertEqual((PACKET / "results.tsv").read_text(), mod.table(mod.compiled(), self.target))
        self.assertEqual({hex(r["start"]): mod.verdict(r, self.target)[0] for r in mod.compiled()},
                         {"0x25d9810": "equal", "0x3691520": "padding", "0x3c322c0": "equal", "0x469fe90": "equal"})

    def test_data_objects_equal_the_node(self):
        counts = mod.data.check(self.doc, self.blob, self.node, self.rel)
        self.assertEqual((counts["objects"], counts["bytes"], counts["cells"]), (4, 136, 4))

    def test_registry_rows(self):
        rows = {}
        for path in json.loads((ROOT / "research/data-windows.json").read_text())["shards"]:
            if path.endswith("-staking-last-data.json"):
                rows.update({w["address"]: w for w in json.loads((ROOT / path).read_text())["data_windows"]})
        self.assertEqual(sorted(rows), [r["address"] for r in self.doc["records"]])
        for r in self.doc["records"]:
            w = rows[r["address"]]
            self.assertEqual((w["size"], w["section"], w["component"], w.get("dependency"), w["source"]["offset"], w["target_body_sha256"]),
                             (r["size"], r["section"], r["component"], r["dependency"], r["offset"], r["sha256"]))

    def test_changed_records_are_refused(self):
        self.assertEqual(mod.unwind_controls(mod.compiled(), self.target), 9)
        self.assertEqual(mod.data_controls(self.doc, self.blob, self.node, self.rel), 24)


if __name__ == "__main__":
    unittest.main()
