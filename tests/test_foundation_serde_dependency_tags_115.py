"""RE-001 issue 3906: 65 foundation serde deserializer monomorphs carry dependency vendored-crates."""
import csv
import hashlib
import importlib.util
import json
import runpy
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-serde-dependency-tags"
SPEC = importlib.util.spec_from_file_location("foundation_serde_dependency_tags", PACKET / "tag.py")
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
tag = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tag)


def registry():
    where = {}
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    for p in ["research/byte-windows.json"] + reg["shards"]:
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            where[w["id"]] = w
    return where


class SerdeDependencyTags115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-serde-dependency-tags/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'review.tsv', 'tag.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_review_rows(self):
        rows = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))
        self.assertEqual(len(rows), 65)
        tagged = [r for r in rows if r["verdict"] == "tag"]
        self.assertEqual(len(tagged), 64)
        self.assertEqual(sum(int(r["size"]) for r in tagged), 325051)
        self.assertEqual({r["window_id"] for r in rows if r["verdict"] != "tag"}, set(tag.EXCLUDE))
        for r in rows:
            self.assertTrue(r["prefix"] in tag.PREFIXES)

    def test_registry_tagged(self):
        where = registry()
        read = tag.image()
        for r in csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"):
            w = where.get(r["window_id"])
            if w is None or r["verdict"] != "tag":
                continue
            self.assertEqual(hex(w["start"]), r["start_va"])
            self.assertEqual(w["end"] - w["start"], int(r["size"]))
            self.assertEqual(l1_shared_before([w])[0].get("dependency"), "vendored-crates", r["window_id"])
            self.assertTrue(w["label"].startswith(r["prefix"]))
            body = read(w["start"], w["end"] - w["start"])
            if "target_body_sha256" in w:
                self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])

    def test_moves_recorded(self):
        moved = (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").read_text().splitlines()
        rows = {(l.split("\t")[0], l.split("\t")[1]) for l in moved[1:] if l.split("\t")[5:6] == ["vendored-crates"]}
        for r in csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"):
            if r["verdict"] == "tag":
                self.assertIn((r["start_va"], r["window_id"]), rows)

    def test_tag_text_negative(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.json"
            p.write_text(json.dumps(dict(windows=[dict(id="a", component="foundation", dependency="x")]), separators=(",", ":")))
            with self.assertRaises(ValueError):
                tag.tag_text(p, "a")
            p.write_text(json.dumps(dict(windows=[dict(id="b", component="foundation")]), separators=(",", ":")))
            tag.tag_text(p, "b")
            self.assertEqual(json.loads(p.read_text())["windows"][0]["dependency"], "vendored-crates")


if __name__ == "__main__":
    unittest.main()
