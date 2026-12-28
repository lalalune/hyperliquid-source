"""Controls for RE-002-node115-deps-wave-annotation: three content decoders of the deps-wave-deployments probe."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-annotation"
ANNOT = "struct variant Hip3DeployAction::SetPerpAnnotation with 5 elements"
GENESIS = "struct variant SpotDeployAction::UserGenesis with 4 elements"


class AnnotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, doc, blob=None):
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob if blob is None else blob)

    def test_records(self):
        t = self.m["verify"](self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["shapes"]), (3, 21588, 20257, 2))
        rows = {r["start"]: r for r in self.doc["records"]}
        self.assertEqual(sorted(rows), [0x3ACA080, 0x574F810, 0x5762A60])
        self.assertEqual(rows[0x3ACA080]["target_names"], [ANNOT])
        self.assertEqual(rows[0x5762A60]["target_names"], [ANNOT])
        self.assertEqual(rows[0x574F810]["target_names"], [GENESIS])
        self.assertEqual(rows[0x3ACA080]["source_body_sha256"], rows[0x5762A60]["source_body_sha256"])
        for r in rows.values():
            self.assertEqual(r["crate"], "serde")
            self.assertIn("VariantAccess", r["symbol"])

    def test_mutations_are_rejected(self):
        row = self.doc["records"][0]
        masked = {f["offset"] + i for f in row["relocations"] for i in range(4)}
        literal = next(i for i in range(row["end"] - row["start"]) if i not in masked)
        blob = bytearray(self.blob)
        blob[row["source_offset"] + literal] ^= 1
        changed = copy.deepcopy(self.doc)
        changed["bodies_sha256"] = hashlib.sha256(blob).hexdigest()
        n = row["end"] - row["start"]
        for r in changed["records"]:
            if r["source_offset"] == row["source_offset"]:
                r["source_body_sha256"] = hashlib.sha256(blob[r["source_offset"]:r["source_offset"] + n]).hexdigest()
        self.rejects(changed, bytes(blob))
        for edit in (lambda r: r.update(end=r["end"] - 1), lambda r: r["relocations"].pop(),
                     lambda r: r["relocations"][0].update(offset=r["relocations"][0]["offset"] + 1),
                     lambda r: r.update(raw_equal_bytes=r["raw_equal_bytes"] + 1),
                     lambda r: r.update(target_names=[GENESIS if r["target_names"] == [ANNOT] else ANNOT])):
            changed = copy.deepcopy(self.doc)
            edit(changed["records"][0])
            self.rejects(changed)

    def test_registered_once(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = index["windows"] + [w for s in index["shards"] for w in json.loads((ROOT / s).read_text())["windows"]]
        rows = [w for w in before(rows) if w.get("target") == "node115"]
        for r in self.doc["records"]:
            found = [w for w in rows if int(w["start"]) < r["end"] and r["start"] < int(w["end"])]
            self.assertEqual([w["id"] for w in found], ["node115-deps-wave-annotation-%x" % r["start"]])
            self.assertEqual(found[0]["dependency"], "vendored-crates")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-deps-wave-annotation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'offline.log', 'scan.py', 'scope.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
