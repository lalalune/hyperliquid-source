"""RE-015 (issue 3909): node 115 foundation binary path selector 0x1564870, relocation-qualified rebuild."""

from __future__ import annotations

from replaced_rows import packet_rows

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-binary-path"
_SPEC = importlib.util.spec_from_file_location("re015_binary_path_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-foundation-binary-path-1564870"


class BinaryPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-binary-path/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'cgu_sensitivity.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/awsb/Cargo.toml', 'harness/awsb/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/global_constants/Cargo.toml', 'harness/global_constants/src/aws_name.rs', 'harness/global_constants/src/chain.rs', 'harness/global_constants/src/lib.rs', 'harness/global_constants/src/static_config.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 16)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x1564870", "0x1564b2b", 699))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (30, 586, 10))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 30)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 2)
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        self.assertEqual(sum(c.startswith("rodata format template") for c in checks), 4)
        self.assertTrue(any("aws_build arm STATIC_CONFIG force vtable" in c for c in checks))
        self.assertTrue(any("run-client arm STATIC_CONFIG force vtable" in c for c in checks))
        self.assertTrue(any(c == "build_dir panic Location base/src/build_mode.rs:175:30" for c in checks))
        self.assertTrue(any(c == "GLOB_DAT import memcpy" for c in checks))
        for lit in ("release", "debug"):
            self.assertTrue(any(c == "rodata literal %r equal to the harness" % lit for c in checks), lit)

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        w, = packet_rows(ROOT, hits, PACKET.name)
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "foundation"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-binary-path/records.json", pointer=["relocations"]))


if __name__ == "__main__":
    unittest.main()
