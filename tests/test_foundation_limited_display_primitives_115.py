"""RE-015 (issue 3909): node 115 LimitedDisplay Debug formatters 0x41ca300 / 0x41ca580 / 0x41ca700, relocation-qualified rebuild."""

from __future__ import annotations

from replaced_rows import packet_rows

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-limited-display-primitives"
_SPEC = importlib.util.spec_from_file_location("re015_ldp_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOWS = {
    "bool": ("node115-foundation-limited-display-debug-bool-41ca300", "0x41ca300", "0x46dd360", 53),
    "f64": ("node115-foundation-limited-display-debug-f64-41ca580", "0x41ca580", "0x46dc810", 127),
    "u64": ("node115-foundation-limited-display-debug-u64-41ca700", "0x41ca700", "0x46dcde0", 421),
}


class LimitedDisplayPrimitiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-limited-display-primitives/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/pfm/Cargo.toml', 'harness/pfm/src/lib.rs', 'harness/pfm/src/limited_display.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_functions(self) -> None:
        self.assertEqual(self.rec["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual([f["type"] for f in self.rec["functions"]], ["bool", "f64", "u64"])
        for f in self.rec["functions"]:
            _wid, start, inner, isize = WINDOWS[f["type"]]
            self.assertEqual((f["start"], f["size"], f["relocation_fields"], f["raw_equal_bytes"]), (start, 120, 5, 101))
            self.assertTrue(f["relocation_qualified"])
            self.assertEqual((f["inner"]["node"], f["inner"]["size"]), (inner, isize))
            self.assertIsNotNone(f["inner"]["registered_window"])
            self.assertEqual(len(f["shared_with_0x41ca780"]), 4)
            self.assertTrue(all(x.endswith(" equal") for x in f["data_checks"]))

    def test_registry_entries(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text(encoding="utf-8"))
        for f in self.rec["functions"]:
            wid = WINDOWS[f["type"]][0]
            hits = [w for w in shard["windows"] if w["id"] == wid]
            self.assertEqual(len(hits), 1)
            w, = packet_rows(ROOT, hits, PACKET.name)
            self.assertEqual((w["start"], w["end"], w["component"]), (int(f["start"], 16), int(f["end"], 16), "foundation"))
            self.assertEqual(w["target_body_sha256"], f["node_sha256"])
            self.assertEqual(w["source"]["offset"], f["ours_offset"])
            body = self.ours[f["ours_offset"]:f["ours_offset"] + 120]
            self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(body).hexdigest())


if __name__ == "__main__":
    unittest.main()
