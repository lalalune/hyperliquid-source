import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-node115-gossip-cache-direct-store-census"
SPEC = importlib.util.spec_from_file_location("cache_store_census", PACKET / "scan.py")
SCAN = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(SCAN)


class GossipCacheDirectStoreCensusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.raw_lines = SCAN.collect()
        cls.expected = json.loads((PACKET / "records.json").read_text())

    def test_regenerated_records_match_target_wide_census(self):
        SCAN.verify_records(self.records, self.expected)
        self.assertEqual(self.records["metrics"], {
            "direct_store_instructions": 191,
            "distinct_fdes": 141,
            "fde_base_groups": 155,
            "same_base_groups_writing_all_three_offsets": 4,
        })
        self.assertEqual(len(self.raw_lines), 191)

    def test_only_four_fde_base_groups_write_all_offsets(self):
        actual = {
            (group["fde_start"], group["fde_end"], group["base"])
            for group in self.records["triple_groups"]
        }
        self.assertEqual(actual, {
            (0x161FA20, 0x161FFB1, "r14"),
            (0x57D2F80, 0x57D329B, "rbx"),
            (0x6211A10, 0x621200C, "r9"),
            (0x6305940, 0x6307C34, "r15"),
        })
        for group in self.records["triple_groups"]:
            self.assertEqual(set(group["displacements"]), {0x80, 0x84, 0x88})

    def test_inflate_candidate_matches_registered_dependency_window(self):
        row = next(
            item for item in load_registry(ROOT)["windows"]
            if item["id"] == "node115-vendor-6305940"
        )
        group = next(g for g in self.records["triple_groups"] if g["fde_start"] == 0x6305940)
        self.assertEqual((row["start"], row["end"]), (group["fde_start"], group["fde_end"]))
        self.assertEqual(row["label"], "libz-sys 1.1.22: inflate")
        self.assertEqual(row["target_body_sha256"], group["fde_sha256"])

    def test_site_omission_is_detected(self):
        mutated = json.loads(json.dumps(self.records))
        mutated["sites"].pop()
        with self.assertRaisesRegex(ValueError, "regenerated record differs"):
            SCAN.verify_records(mutated, self.expected)

    def test_manifest_covers_packet_files(self):
        entries = {}
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-gossip-cache-direct-store-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'groups.tsv', 'objdump-candidates.txt', 'offline-log.txt', 'records.json', 'scan.py', 'sites.tsv'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            entries[name] = digest
        self.assertEqual(set(entries), {
            "README.md", "groups.tsv", "objdump-candidates.txt", "offline-log.txt",
            "records.json", "scan.py", "sites.tsv"
        })
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
