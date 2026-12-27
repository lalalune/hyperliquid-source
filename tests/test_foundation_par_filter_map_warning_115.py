"""RE-015 (issue 3909): node 115 foundation large par_filter_map warning 0x46dc2d0, relocation-qualified rebuild."""

from __future__ import annotations

from replaced_rows import packet_rows

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-par-filter-map-warning"
_SPEC = importlib.util.spec_from_file_location("re015_par_filter_map_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-foundation-par-filter-map-warning-46dc2d0"
FMT_WINDOW_ID = "node115-foundation-limited-display-debug-usize-41ca780"


class ParFilterMapWarningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-par-filter-map-warning/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'formatter.bin', 'formatters.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/global_constants/Cargo.toml', 'harness/global_constants/src/aws_name.rs', 'harness/global_constants/src/chain.rs', 'harness/global_constants/src/lib.rs', 'harness/global_constants/src/static_config.rs', 'harness/pfm/Cargo.toml', 'harness/pfm/src/lib.rs', 'harness/pfm/src/limited_display.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 16)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x46dc2d0", "0x46dc44f", 383))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (16, 321, 2))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 16)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 1)
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        self.assertEqual(sum(c.startswith("rodata format template") for c in checks), 1)
        self.assertEqual(sum(c.startswith("rodata literal") for c in checks), 1)
        self.assertEqual(sum(c.startswith("crate-private AtomicBool") for c in checks), 1)
        self.assertEqual(sum("not a registered window" in c for c in checks), 1)
        unregistered = sorted(r["node_target"] for r in self.rec["operands"] if "not a registered window" in r["check"])
        self.assertEqual(unregistered, ["0x63f0a50"])
        self.assertTrue(any(FMT_WINDOW_ID in c for c in checks))

    def test_formatter_and_callee_chain(self) -> None:
        g = self.rec["formatter"]
        self.assertEqual((g["start"], g["end"], g["size"]), ("0x41ca780", "0x41ca7f8", 120))
        self.assertTrue(g["relocation_qualified"])
        self.assertEqual((g["relocation_fields"], g["raw_equal_bytes"]), (5, 102))
        self.assertEqual(g["ours_sha256"], hashlib.sha256((PACKET / "formatter.bin").read_bytes()).hexdigest())
        self.assertIn("Debug", g["ours_symbol"])
        self.assertIn("421 B masked-equal at 0x46dcde0", g["callee_chain"])
        self.assertEqual(len(g["data_checks"]), 3)
        chains = [r for r in self.rec["operands"] if "callee_chain" in r]
        self.assertEqual(sorted(r["node_target"] for r in chains), ["0x41ca780", "0x41ca900"])
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == FMT_WINDOW_ID]
        self.assertEqual(len(hits), 1)
        hits = packet_rows(ROOT, hits, PACKET.name)
        self.assertEqual((hits[0]["start"], hits[0]["end"]), (verify.FMT_VA, verify.FMT_END))
        self.assertEqual(hits[0]["source"]["body_sha256"], g["ours_sha256"])
        self.assertEqual(hits[0]["target_body_sha256"], g["node_sha256"])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w, = packet_rows(ROOT, hits, PACKET.name)
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "foundation"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-par-filter-map-warning/records.json", pointer=["relocations"]))


if __name__ == "__main__":
    unittest.main()
