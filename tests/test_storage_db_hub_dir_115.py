"""RE-015 (issue 3909): node 115 storage db_hub directory consumer of STATIC_CONFIG 0x57c4420, relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-db-hub-dir"
_SPEC = importlib.util.spec_from_file_location("re015_db_hub_dir_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-storage-db-hub-dir-57c4420"


class DbHubDirTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-db-hub-dir/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/gc/Cargo.toml', 'harness/gc/src/lib.rs', 'harness/hub/Cargo.toml', 'harness/hub/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 12)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x57c4420", "0x57c461c", 508))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (21, 442, 3))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 21)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 1)
        self.assertTrue(any(c.startswith("rodata 27 B equal to the harness: c0182f68797065726c69717569645f646174612f64625f687562") for c in checks))
        self.assertTrue(any(c.startswith("direct call to the out-of-line BTreeMap::from_iter instance") for c in checks))
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        locs = [(p["file"].rsplit("/library/", 1)[1], p["line"], p["col"]) for p in self.rec["panic_locations"]]
        self.assertEqual(locs, [("alloc/src/string.rs", 2916, 14), ("std/src/sync/once.rs", 219, 20)])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-storage.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "storage"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        if w.get("relocations") is None:
            self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
        else:
            self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
            self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-db-hub-dir/records.json", pointer=["relocations"]))


if __name__ == "__main__":
    unittest.main()
