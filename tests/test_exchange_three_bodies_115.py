"""RE-010 #3919: archived exchange body comparisons."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from bole_rate115 import load_image
from byte_progress import compare, load_registry
from replaced_rows import ReplacedRows


class ExchangeThreeBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        cls.rows = l1_shared_before(load_registry(ROOT)["windows"])
        cls.chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_bytes()))

    def test_three_bodies(self):
        self.check("RE-010-node115-exchange-three-bodies", [0x2420b60, 0x2c59360, 0x36939f0], 1034)

    def test_cleared_group_vote(self):
        self.check("RE-010-node115-exchange-cleared-group", [0x2420c90], 457)

    def test_digest_gate(self):
        self.check("RE-010-node115-exchange-snapshot-gate", [0x5a6db30], 511)

    def test_prune_retain_callees(self):
        self.check("RE-010-i3919-exchange-prune-retain-callees", [0x239afd0, 0x24c2af0, 0x2dcf770], 3208)

    def test_outcome_deployer(self):
        self.check("RE-010-node115-exchange-outcome-deployer", [0x420e470], 749)

    def test_deployer_row(self):
        self.check("RE-010-node115-exchange-outcome-deployer-row", [0x420de90], 699)

    def test_begin_block_drops_wave2(self):
        self.check("RE-010-i3919-exchange-begin-block-drops-wave2", [0x24fee80, 0x2c87230, 0x2c8b060, 0x2c8c860, 0x2ca2d10], 418)

    def test_begin_block_drops_wave3(self):
        self.check("RE-010-i3919-exchange-begin-block-drops-wave3", [0x22fd6f0, 0x22ff180, 0x2300e30, 0x23025c0, 0x2c8bf50, 0x2c8daa0], 880)

    def test_begin_block_drops_wave4(self):
        self.check("RE-010-i3919-exchange-begin-block-drops-wave4", [0x2c9ff60, 0x2ca0220], 321)

    def test_begin_block_drops_wave5(self):
        self.check("RE-010-i3919-exchange-begin-block-drops-wave5", [0x2c8e550], 227)

    def test_begin_block_drops_wave6(self):
        self.check("RE-010-i3919-exchange-begin-block-drops-wave6", [0x247f880, 0x2c87980], 328)

    def test_begin_block_l1map_collect(self):
        self.check("RE-010-i3919-exchange-begin-block-l1map-collect", [0x2cfc3e0], 354)

    def test_l1map_from_rows(self):
        self.check("RE-010-i3919-exchange-l1map-from-rows", [0x4dc00f0], 272)

    def test_l1map_from_string_rows(self):
        self.check("RE-010-i3919-exchange-l1map-from-string-rows", [0x4dbf670, 0x5b2cd40], 709)

    def test_l1map_try_collect(self):
        self.check("RE-010-i3919-exchange-l1map-try-collect", [0x50fa520, 0x50fa820], 1532)

    def test_l1map_try_collect_outlined(self):
        self.check("RE-010-i3919-exchange-l1map-try-collect-outlined", [0x27854b0], 750)

    def test_begin_block_keyset_collect(self):
        self.check("RE-010-i3919-exchange-begin-block-keyset-collect", [0x22c06b0, 0x26d2df0, 0x294c650], 983)

    def test_serialize_field_pretty(self):
        self.check("RE-010-i3919-exchange-serialize-field-pretty", sorted([
            0x282d080, 0x282d220, 0x282d6a0, 0x282d770, 0x293aa60, 0x2b6e9d0, 0x2b6eb70, 0x2b6ec80,
            0x4e0a690, 0x4e0a760, 0x4e0a980, 0x4e0ab50, 0x4e0b0f0, 0x5670ad0, 0x5671c10]), 3015, code_size=402)

    def test_serialize_entry_option(self):
        self.check("RE-010-i3919-exchange-serialize-entry-option", [0x464c5b0], 233)

    def test_context_serialize(self):
        self.check("RE-010-i3919-exchange-context-serialize", [0x421d730, 0x4308110], 1005)

    def test_spot_serialize(self):
        self.check("RE-010-i3919-exchange-spot-serialize", [0x3bfd020], 800)

    def test_hardfork_serialize(self):
        self.check("RE-010-i3919-exchange-hardfork-serialize", [0x4200260], 661)

    def test_twapid_deserialize(self):
        self.check("RE-010-i3919-exchange-twapid-deserialize", [0x2d2be50, 0x38ca900], 34)

    def test_bin_seq_visit(self):
        self.check("RE-010-i3919-exchange-bin-seq-visit", [0x1829e00, 0x2fafbd0, 0x48032e0], 1524)

    def test_collect_seq_510(self):
        self.check("RE-010-i3919-exchange-collect-seq-510", [0x2563e90, 0x4615470, 0x503b160], 2472)

    def test_collect_seq_200(self):
        self.check("RE-010-i3919-exchange-collect-seq-200", [0x462fc80], 808)

    def test_spot_notional_collectors(self):
        self.check("RE-010-i3919-exchange-spot-collect", [0x50f90b0, 0x50f9bc0, 0x5b7db70, 0x5b8b400], 1304)

    def test_perp_books_serialize(self):
        self.check("RE-010-i3919-exchange-perp-books-serialize", [0x42013b0], 649)

    def test_ok_or_forward(self):
        self.check("RE-010-i3919-exchange-ok-or-forward", [0x2c6bad0], 285)

    def test_l1map_pairs_entry(self):
        # Already registered by foundation as node115-jsonentry-variant-507af50 (layout stand-in);
        # this packet adds type-level evidence only and registers no window.
        self.check("RE-010-i3919-exchange-l1map-pairs-entry", [0x507af50], 349, registered=False)

    def check(self, name, starts, size, code_size=None, registered=True):
        packet = ITEMS / name
        image = self.image
        code = bytes.fromhex((packet / "rebuilt.hex").read_text())
        records = json.loads((packet / "bindings.json").read_text())["records"]
        # Later relocation packets can promote an excerpt, more than once. Audit
        # this packet's original Rust bytes against the same live target range,
        # and every row above it against node #115.
        windows = {}
        evidence = str((packet / "bindings.json").relative_to(ROOT))
        for live in self.rows:
            if live["start"] not in starts and evidence not in (
                    live.get("evidence"), (live.get("prior_candidate") or {}).get("evidence")):
                continue
            later = []
            for candidate in self.chain.chain(live):
                if candidate.get("evidence") != evidence:
                    later.append(candidate)
                    continue
                for key in ("id", "target", "component", "start", "end", "target_body_sha256"):
                    self.assertEqual(candidate[key], live[key])
                self.assertEqual(candidate["target"], "node115")
                self.assertEqual(candidate.get("dependency"), live.get("dependency"))
                self.assertNotIn(live["start"], windows)
                windows[live["start"]] = candidate
                for row in later:
                    self.chain.compare(row)
                break
        self.assertEqual(sorted(windows), starts if registered else [])
        total = 0
        for row in records:
            start, end = row["start"], row["end"]
            self.assertEqual(image.exact_fde(start), (start, end))
            at = image.offset(start)
            linked = image.blob[at:at + end - start]
            source = code[row["source_offset"]:][:end - start]
            metrics = compare(source, linked, row["relocations"])
            self.assertTrue(metrics["relocation_qualified"])
            masked = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4)}
            self.assertEqual(masked, {i for b in row["bindings"] for i in range(b["offset"], b["offset"] + 4)})
            if registered:
                window = windows[start]
                if "dependency" in row:
                    self.assertEqual(window["dependency"], row["dependency"])
                self.assertEqual(window["end"], end)
                self.assertEqual(window["component"], "exchange")
                self.assertEqual(window["target_body_sha256"], hashlib.sha256(linked).hexdigest())
                self.assertEqual(window["source"]["path"], str(packet.relative_to(ROOT) / "rebuilt.hex"))
                self.assertEqual(window["source"]["offset"], row["source_offset"])
                self.assertEqual(window["source"]["body_sha256"], hashlib.sha256(source).hexdigest())
            total += end - start
        self.assertEqual((len(records), total, len(code)), (len(starts), size, code_size or size))


if __name__ == "__main__":
    unittest.main()
