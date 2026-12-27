"""RE-015 (issue 3909): node 115 storage AwsName-gated directory removal 0x1563fc0, relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-name-gated-cleanup-gate"
_SPEC = importlib.util.spec_from_file_location("re015_name_gated_cleanup_gate_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-storage-name-gated-cleanup-gate-1563fc0"


class NameGatedCleanupGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/gc/Cargo.toml', 'harness/gc/src/lib.rs', 'harness/store/Cargo.toml', 'harness/store/src/lib.rs', 'harness/util/Cargo.toml', 'harness/util/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 12)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x1563fc0", "0x1564116", 342))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (16, 281, 2))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])
        self.assertEqual(self.rec["aws_set_mask"]["node"], "0x2000800a1")
        self.assertEqual(self.rec["aws_set_mask"]["ours"], "0x2000800a1")

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 16)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 1)
        self.assertTrue(any(c == "rodata 10 B equal to the harness: remove_dir" for c in checks))
        self.assertTrue(any("node115-fp-storage-retries-1561530" in c for c in checks))
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        locs = [(p["file"].rsplit("/library/", 1)[1], p["line"], p["col"]) for p in self.rec["panic_locations"]]
        self.assertEqual(locs, [("std/src/sync/once.rs", 219, 20), ("std/src/sync/once.rs", 219, 20)])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-storage.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "foundation"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        old = w["prior_candidate"]
        for key in ("id", "start", "end", "component", "target_body_sha256"):
            self.assertEqual(w[key], old[key])
        self.assertEqual(old["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(old["relocations"], dict(path="research/work-items/RE-015-node115-name-gated-cleanup-gate/records.json",
                                                  pointer=["relocations"]))
        # The retry packet places the gate along with the calls it controls.
        base = "research/work-items/RE-009-i3910-retries34"
        self.assertEqual(w["evidence"], base + "/comparison.json")
        self.assertNotIn("relocations", w)
        proof = json.loads((ROOT / w["evidence"]).read_bytes())
        row, = [r for r in proof["records"] if r["start"] == verify.FN_VA]
        self.assertEqual([f["offset"] for f in row["fields"]], [f["offset"] for f in self.rec["relocations"]])
        body = bytearray(self.ours)
        for f in row["fields"]:
            off = f["offset"]
            self.assertEqual(f["width"], 4)
            struct.pack_into("<i", body, off, f["selected"] - (verify.FN_VA + off + 4))
        offset = row["source_offset"]
        self.assertEqual(w["source"], dict(path=base + "/placed.bin", encoding="binary", offset=offset,
                                          length=len(body), body_sha256=hashlib.sha256(body).hexdigest()))
        self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
        self.assertEqual((ROOT / w["source"]["path"]).read_bytes()[offset:offset + len(body)], body)


if __name__ == "__main__":
    unittest.main()
