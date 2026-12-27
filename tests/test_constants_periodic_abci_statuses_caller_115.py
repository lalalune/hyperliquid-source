"""RE-015 (issue 3909): node 115 periodic ABCI state path pair 0x38d8240 (caller of 0x38d8100), relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-periodic-abci-statuses-caller"
_SPEC = importlib.util.spec_from_file_location("re015_periodic_abci_caller_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-abci-periodic-abci-state-paths-38d8240"


class PeriodicAbciStatusesCallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()
        promotion_path = ROOT / "research/work-items/RE-009-i3923-abci-relocations-wave2-115"
        spec = importlib.util.spec_from_file_location("periodic_abci_caller_promotion", promotion_path / "rebuild.py")
        cls.promotion = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.promotion)
        cls.registry = verify.byte_progress.load_registry(ROOT)["windows"]
        cls.current = next(w for w in cls.registry if w["id"] == WINDOW_ID)
        while cls.current.get("evidence") != "research/work-items/RE-009-i3923-abci-relocations-wave2-115/comparison.json" and "prior_candidate" in cls.current:
            cls.current = cls.current["prior_candidate"]
        # Replay only this caller, using the promotion's metadata-only resolver.
        entries, foundation = cls.promotion.discover_prior_entries(
            windows_override=cls.registry, allowed_ids={WINDOW_ID})
        cls.data, cls.sections = cls.promotion.load_binary()
        cls.replayed, cls.placed = cls.promotion.run_placement(
            entries, foundation, cls.data, cls.sections,
            cls.promotion.ElfSymbolTables(cls.data, cls.sections))
        cls.pinned = json.loads((promotion_path / "comparison.json").read_text(encoding="utf-8"))

    def test_manifest(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'REPLAY-3929.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/abci_paths/Cargo.toml', 'harness/abci_paths/src/lib.rs', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/liner_date/Cargo.toml', 'harness/liner_date/src/lib.rs', 'harness/statuses/Cargo.toml', 'harness/statuses/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'variants.py', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 12)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x38d8240", "0x38d8416", 470))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (23, 379, 3))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(self.rec["masked_equal_twins"], [])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 23)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 1)
        self.assertTrue(any("node115-abci-periodic-abci-state-path-38d8100" in c for c in checks))
        self.assertTrue(any(c.startswith("rodata 10 B equal to the harness: c0062f646174612fc000") for c in checks))
        self.assertTrue(any(c == "promoted &str static equal to the harness: periodic_abci_state_statuses" for c in checks))
        self.assertEqual(sum("force-instances" in c for c in checks), 2)
        locs = [(p["file"].rsplit("/library/", 1)[1], p["line"], p["col"]) for p in self.rec["panic_locations"][1:]]
        self.assertTrue(self.rec["panic_locations"][0]["file"].endswith("chrono/src/datetime/mod.rs"))
        self.assertEqual(locs, [("std/src/sync/once.rs", 219, 20)])

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-abci.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(hits), 1)
        current = hits[0]
        # The original compiler output remains pinned after relocation promotion.
        w = self.promotion.unwrap_original(current, {})
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "abci"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(w["source"], dict(
            path="research/work-items/RE-015-node115-periodic-abci-statuses-caller/ours.bin",
            encoding="binary", offset=0, length=470,
            body_sha256=hashlib.sha256(self.ours).hexdigest()))
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-periodic-abci-statuses-caller/records.json", pointer=["relocations"]))

    def test_current_promotion_reproduces(self) -> None:
        self.assertEqual(self.pinned["target_sha256"], verify.TARGET_SHA256)
        self.assertEqual(len(self.replayed["records"]), 1)
        for key in ("records", "windows"):
            hits = [r for r in self.pinned[key] if r["id"] == WINDOW_ID]
            self.assertEqual(len(hits), 1)
            pinned = hits[0]
            self.assertEqual(pinned["source_offset"], self.current["source"]["offset"])
            # A one-window replay starts at zero in its own output buffer.
            self.assertEqual(self.replayed[key][0], dict(pinned, source_offset=0))
        w = self.current
        self.assertEqual((w["start"], w["end"], w["component"], w["target"]),
                         (verify.FN_VA, verify.FN_END, "abci", "node115"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertEqual(w["source"]["encoding"], "binary")
        self.assertEqual(w["source"]["length"], 470)
        self.assertEqual(self.promotion.load_source_body(w["source"], 470, {}), self.placed)
        self.assertEqual(self.promotion.resolve_relocs(w, {}), self.replayed["records"][0]["relocations"])
        win = self.replayed["windows"][0]
        self.assertEqual((win["old_raw_equal_bytes"], win["old_relocations"]), (379, 23))
        self.assertEqual(win["relocations_placed"] + win["remaining_relocations_count"], 23)

    def test_promotion_corruption_controls(self) -> None:
        neg = self.promotion.run_negative_controls(
            self.replayed, self.placed, self.data, self.sections)
        self.assertEqual((neg["shift_4b_failed"], neg["bitflip_1b_failed"]), (1, 1))
        placed = self.replayed["windows"][0]["placed_relocations"]
        self.assertGreater(len(placed), 0)
        self.assertEqual(neg["reloc_shift_8b_failed"], len(placed))
        bad_source = dict(self.current["source"], body_sha256="0" * 64)
        with self.assertRaisesRegex(RuntimeError, "source body sha256 mismatch"):
            self.promotion.load_source_body(bad_source, 470, {})
        section = self.sections[".text"]
        offset = section["offset"] + verify.FN_VA - section["address"]
        target = self.data[offset:offset + 470]
        remaining = self.replayed["records"][0]["relocations"]
        # A placed operand is no longer masked: every corrupt placement must fail.
        for relocation in placed:
            with self.subTest(offset=relocation["offset"]):
                corrupted = bytearray(self.placed)
                corrupted[relocation["offset"]] ^= 1
                self.assertFalse(verify.byte_progress.compare(
                    bytes(corrupted), target, remaining)["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
