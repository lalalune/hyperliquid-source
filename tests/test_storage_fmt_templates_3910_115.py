"""RE-009 issue 3910: merged format templates and db/src file names reached only by storage code."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-storage-fmt-templates"
sys.path[:0] = [str(PACKET), str(ROOT / "tools")]
import templates  # noqa: E402
import byte_progress  # noqa: E402


class StorageFmtTemplates115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3910-storage-fmt-templates/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'probe-src/Cargo.lock', 'probe-src/Cargo.toml', 'probe-src/db/Cargo.toml', 'probe-src/db/src/block_reader.rs', 'probe-src/db/src/db_home.rs', 'probe-src/db/src/db_hub.rs', 'probe-src/db/src/lib.rs', 'probe-src/db/src/owned_db_home.rs', 'probe-src/db/src/rocks_db.rs', 'probe.bin', 'records.json', 'target.json', 'templates.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        self.assertEqual(templates.verify(), 34)
        doc = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(sum(r["size"] for r in doc["records"]), 1009)
        self.assertEqual(sum(r["kind"] == "panic Location file name" for r in doc["records"]), 5)

    def test_probe_source_formats_templates(self):
        lib = (PACKET / "probe-src/db/src/lib.rs").read_text()
        doc = json.loads((PACKET / "records.json").read_text())
        for r in doc["records"]:
            if r["kind"] == "format template":
                self.assertIn(templates.rust_literal(r["text"]), lib, r["address"])
            else:
                self.assertTrue((PACKET / "probe-src" / r["text"]).is_file(), r["address"])

    def test_data_windows(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        mine = [r for r in coverage["data_windows"] if r["id"].startswith("node115-storage-str-")]
        self.assertEqual(len(mine), 34)
        self.assertEqual(sum(r["bytes"] for r in mine), 1009)
        self.assertTrue(all(r["raw_equal"] and r["component"] == "storage" and r["section"] == ".rodata"
                            for r in mine))
        self.assertEqual(sum(1 for r in mine if r.get("dependency") == "vendored-crates"), 10)


if __name__ == "__main__":
    unittest.main()
