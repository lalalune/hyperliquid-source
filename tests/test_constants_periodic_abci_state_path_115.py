"""RE-015 (#3909): node #115 STATIC_CONFIG consumer 0x38d8100 (periodic ABCI state path) checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-periodic-abci-state-path"
_SPEC = importlib.util.spec_from_file_location("re015_periodic_abci_state_path_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-abci-periodic-abci-state-path-38d8100"


class PeriodicAbciStatePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-periodic-abci-state-path/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/abci_paths/Cargo.toml', 'harness/abci_paths/src/lib.rs', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/liner_date/Cargo.toml', 'harness/liner_date/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'ours_caller.bin', 'records.json', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)
        self.assertFalse((PACKET / "linked.bin").exists())

    def test_function_identity(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x38d8100", "0x38d823b", 315))
        self.assertTrue(f["masked_equal"])
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual(f["operands"], 17)
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"]), (15, 257))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(sorted({r["kind"] for r in self.rec["relocations"]}), [2, 4, 9])
        regions = [r["region"] for r in self.rec["operands"]]
        self.assertEqual((regions.count("got"), regions.count("data"), regions.count("text"), regions.count("internal"), regions.count("plt")), (7, 5, 2, 2, 1))

    def test_caller_negative_recorded(self) -> None:
        c = self.rec["caller_negative"]
        self.assertFalse(c["matched"])
        self.assertEqual((c["start"], c["node_size"], c["ours_size"]), ("0x38d8240", 470, 501))
        self.assertLess(c["positional_masked_equal_bytes"], 470)

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-abci.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["start"], hits[0]["end"]), (verify.FN_VA, verify.FN_END))
        self.assertEqual(hits[0]["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(hits[0]["component"], "abci")
        # Wave 2 placed only the resolved fields and retained the original compiler evidence.
        wave = "research/work-items/RE-009-i3923-abci-relocations-wave2-115"
        active = hits[0]
        while active.get("evidence") != wave + "/comparison.json" and "prior_candidate" in active:
            active = active["prior_candidate"]
        self.assertEqual(active["target"], "node115")
        prior = active["prior_candidate"]
        for key in ("id", "start", "end", "target_body_sha256", "component", "target"):
            self.assertEqual(prior[key], active[key])
        self.assertEqual(prior["source"], dict(path=str(PACKET.relative_to(ROOT) / "ours.bin"),
                                               encoding="binary", offset=0, length=len(self.ours),
                                               body_sha256=hashlib.sha256(self.ours).hexdigest()))
        self.assertEqual(prior["relocations"], {"path": "research/work-items/RE-015-node115-periodic-abci-state-path/records.json", "pointer": ["relocations"]})

        wave = "research/work-items/RE-009-i3923-abci-relocations-wave2-115"
        self.assertEqual(active["evidence"], wave + "/comparison.json")
        self.assertEqual(active["relocations"], {"path": active["evidence"], "pointer": ["records", 203, "relocations"]})
        row = json.loads((ROOT / active["evidence"]).read_bytes())["records"][203]
        self.assertEqual((row["id"], row["start"], row["end"]), (active["id"], active["start"], active["end"]))
        digest = "7778188506bbfaae6af3039a27f8dba574948d490b1f590b6cae9e3643829aba"
        self.assertEqual(active["source"], dict(path=wave + "/placed.bin", encoding="binary",
                                                offset=131719, length=len(self.ours), body_sha256=digest))
        self.assertEqual((row["source_offset"], row["source_body_sha256"]), (131719, digest))
        placed = (ROOT / active["source"]["path"]).read_bytes()[131719:131719 + len(self.ours)]
        self.assertEqual(hashlib.sha256(placed).hexdigest(), digest)
        remaining = [{k: r[k] for k in ("offset", "width", "kind", "addend")}
                     for r in self.rec["relocations"] if r["offset"] not in (97, 140, 208, 272, 303, 311)]
        self.assertEqual(row["relocations"], remaining)
        constants = json.loads((ROOT / "research/byte-windows/fp-constants.json").read_text(encoding="utf-8"))
        self.assertFalse(any(w["start"] == verify.FN_VA for w in constants["windows"]))


if __name__ == "__main__":
    unittest.main()
