import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-prune-iterator"
spec = importlib.util.spec_from_file_location("prune_iterator_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class PruneIterator115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = json.loads((PACKET / "compiler.json").read_text())
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.linked = (PACKET / "placed.bin").read_bytes()

    def test_exact_placements(self):
        self.assertEqual(self.doc["target_sha256"], v.uw.SHA256)
        self.assertEqual([r["start"] for r in self.doc["records"]], list(v.STARTS))
        self.assertEqual(json.loads(v.SHARD.read_text()), v.shard(self.doc))
        v.check_source(self.source)
        obj = self.source["iterator"]
        code = bytes.fromhex(obj["body"])
        self.assertEqual(len(self.linked), 968)
        for i, r in enumerate(self.doc["records"]):
            a = r["start"]
            placed = self.linked[i*v.N:(i+1)*v.N]
            self.assertEqual(v.sha(placed), r["target_body_sha256"])
            self.assertEqual((r["source_offset"], r["source_body_sha256"]), (i*v.N, v.sha(placed)))
            row = v.shard(self.doc)["windows"][i]
            old = row["prior_candidate"]
            for key in ("id", "component", "target", "dependency", "start", "end", "target_body_sha256"):
                self.assertEqual(row[key], old[key])
            self.assertEqual(placed, v.place(code, a, obj["fields"], r["destinations"]))
            self.assertEqual(v.compare(code, placed, obj["fields"]), r["original"])
            self.assertEqual(r["original"]["equal_non_relocation_bytes"], 210)
            self.assertEqual(r["linked"]["raw_equal_bytes"], 242)
            self.assertFalse(r["relocations"])
            # Rebinding the other tracker's two drops must change even a same-size body.
            other = self.doc["records"][i ^ 1]["destinations"]
            self.assertNotEqual(v.place(code, a, obj["fields"], other), placed)

    def test_reject_corrupt_compiler_fields(self):
        for key, bad in [("offset", 86), ("kind", 9), ("symbol", "_Unwind_Resume"),
                         ("addend", -3), ("width", 8)]:
            changed = copy.deepcopy(self.source)
            changed["iterator"]["fields"][0][key] = bad
            with self.assertRaises(ValueError):
                v.check_source(changed)
        changed = copy.deepcopy(self.source)
        changed["iterator"]["body"] = changed["iterator"]["body"][:-2]
        with self.assertRaises(ValueError):
            v.check_source(changed)

    def test_reject_unwind_changes(self):
        expected = self.source["iterator"]["frame"]
        for key in ("cfa", "cie", "lsda", "range"):
            bad = expected[key] - 1 if key == "range" else expected[key][:-2]
            with self.assertRaises(ValueError):
                v.check_frame({**expected, key: bad}, expected, v.N)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-prune-iterator/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'compiler.json', 'iterator.rs', 'offline.log', 'placed.bin', 'prior.json', 'records.json', 'verify.py'])
        manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        seen = set()
        for line in manifest:
            digest, path = line.split()
            self.assertEqual(v.sha((PACKET / path).read_bytes()), digest)
            seen.add(path)
        self.assertEqual(seen, {"README.md", "build.sh", "iterator.rs", "verify.py",
                                "compiler.json", "records.json", "placed.bin", "offline.log", "prior.json"})


if __name__ == "__main__":
    unittest.main()
