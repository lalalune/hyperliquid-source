"""RE-001-i3928-staking-last-texts: both texts equal the node, are literals of the matched source, and are registered."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3928-staking-last-texts"
SPEC = importlib.util.spec_from_file_location("staking_last_texts_115", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class StakingLastTexts115(unittest.TestCase):
    def test_manifest(self):
        listed = dict(reversed(line.split("  ", 1)) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3928-staking-last-texts/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.py', 'data.bin', 'offline.log', 'records.json', 'verify.py'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_objects_equal_the_node_and_changes_are_refused(self):
        counts = mod.main()
        self.assertEqual((counts["objects"], counts["bytes"], counts["slots"]), (2, 60, 0))

    def test_registry_rows(self):
        doc = json.loads((PACKET / "records.json").read_text())
        top = json.loads((ROOT / "research/data-windows.json").read_text())
        path = "research/data-windows/fp-staking-staking-last-texts.json"
        self.assertIn(path, top["shards"])
        rows = {w["address"]: w for w in json.loads((ROOT / path).read_text())["data_windows"]}
        self.assertEqual(sorted(rows), [r["address"] for r in doc["records"]])
        for r in doc["records"]:
            w = rows[r["address"]]
            self.assertEqual((w["size"], w["section"], w["component"], w["source"]["offset"], w["target_body_sha256"]),
                             (r["size"], r["section"], r["component"], r["offset"], r["sha256"]))


if __name__ == "__main__":
    unittest.main()
