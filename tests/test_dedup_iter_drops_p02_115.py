"""Recheck the node #115 DedupSortedIter drop windows of BTreeMap bulk build against the captured bytes."""
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import unfilled  # noqa: E402  (default pattern: relocation-fill packets only, which include the RE-002 i11390 waves)

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-001-node115-dedup-iter-drops-p02"
spec = importlib.util.spec_from_file_location("dedup_iter_p02_match", HERE / "match.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class DedupIterDrops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t, cls.doc, cls.blob = mod.recheck()

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (HERE / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'callers.py', 'controls.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'match.py', 'objfile.py', 'offline.log', 'windows.json'])
        for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest, name)

    def test_registered(self):
        for i, r in enumerate(self.doc["records"]):
            w = unfilled(self.t.win[r["start"]])  # the row before the RE-002 rust-core relocation wave
            self.assertEqual((w["end"], w["target_body_sha256"], w["dependency"]), (r["end"], r["target_body_sha256"], "rust-core"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])

    def test_corrupted_code_byte_is_rejected(self):
        for r in self.doc["records"]:
            n = r["end"] - r["start"]
            body = self.blob[r["source_offset"]:r["source_offset"] + n]
            masks = {x["offset"] + k for x in r["relocations"] for k in range(-2, 4)}
            bad = bytearray(self.t.at(r["start"], n))
            bad[next(i for i in range(n) if i not in masks)] ^= 0xFF
            self.assertFalse(mod.equal(body, bytes(bad), r["relocations"])["relocation_qualified"])

    def test_wrong_import_is_rejected(self):
        for r in self.doc["records"]:
            rels = [dict(y) for y in r["relocations"]]
            k = next(i for i, x in enumerate(rels) if x["symbol"] == "_Unwind_Resume")
            rels[k]["symbol"] = "abort"
            self.assertIsNone(mod.check(self.t, r["start"], rels))

    def test_four_windows(self):
        self.assertEqual(sorted(hex(r["start"]) for r in self.doc["records"]), ["0x1c5a1b0", "0x1c5a210", "0x1c5b150", "0x1c5b380"])


if __name__ == "__main__":
    unittest.main()
