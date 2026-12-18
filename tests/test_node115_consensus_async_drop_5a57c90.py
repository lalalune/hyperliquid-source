import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-async-drop-5a57c90"
START = 0x5A57C90
END = 0x5A57D09
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_DIFFS = [10, 56, 111]


class AsyncDrop5A57C90(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location(
            "async_drop_5a57c90_rebuild", PACKET / "rebuild.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_archived_candidate_is_exact_negative(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        self.assertEqual(hashlib.sha256(mod.TARGET.read_bytes()).hexdigest(), TARGET_SHA256)
        cmp = mod.check()
        self.assertEqual(cmp["bytes"], END - START)
        self.assertEqual(cmp["raw_equal_bytes"], 102)
        self.assertEqual(cmp["relocation_bytes"], 20)
        self.assertEqual(cmp["non_relocation_bytes"], 101)
        self.assertEqual(cmp["equal_non_relocation_bytes"], 98)
        self.assertEqual(cmp["non_relocation_difference_offsets"], EXPECTED_DIFFS)
        self.assertFalse(cmp["raw_equal"])
        self.assertFalse(cmp["relocation_qualified"])

    def test_records_layout_controls_and_destinations(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec = doc["record"]
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["status"], "negative-no-registration")
        self.assertEqual((rec["start"], rec["end"], rec["source_length"]), (START, END, 121))
        self.assertEqual(rec["source_type_sizes"], {"outer": 568, "first": 480, "second": 432})
        self.assertEqual(rec["source_body_sha256"], "dfcf1f527375db1e94f1d50559c52ed9825a0624188a3343f1d16656c37b4915")
        self.assertEqual(rec["target_body_sha256"], "2cd44acbb165d7bf2159ccfc90062db9d129abb7344b8f48e95abc32b098d0a1")
        self.assertEqual(rec["comparison"]["non_relocation_difference_offsets"], EXPECTED_DIFFS)
        self.assertFalse(rec["comparison"]["relocation_qualified"])
        self.assertEqual([(c["name"], c["source_length"], c["same_length"]) for c in rec["controls"]], [
            ("simple Vec without the 56-byte repr(C) local", 118, False),
            ("byte-aligned 72-byte capture", 120, False),
            ("async fn argument instead of one async-move capture", 145, False),
        ])
        destinations = rec["target_relocation_destinations"]
        self.assertEqual([d.get("direct_call") for d in destinations], [
            0x5A462F0, None, 0x5A47120, None, 0x63F0A50,
        ])
        self.assertEqual([d["got_slot"] for d in destinations if "got_slot" in d], [0x64DF4A0] * 2)
        for dest in destinations:
            if "got_slot" in dest:
                self.assertEqual(dest["slot_disk_value"], 0)
                self.assertEqual(dest["dynamic_relocations"], [{"type": 8, "addend": 0x635DE30}])
        self.assertEqual(len(rec["direct_callers"]), 17)
        self.assertEqual(len({r["caller_fde"] for r in rec["caller_attribution"]}), 6)
        self.assertTrue(all(not r["source_locations"] for r in rec["caller_attribution"]))
        self.assertEqual(len(rec["fde"]), 1)
        self.assertEqual((rec["fde"][0]["start"], rec["fde"][0]["end"]), (START, END))

    def test_clean_rebuild_hash_snapshots_are_identical(self):
        first = (PACKET / "rebuild-clean-1.sha256").read_bytes()
        second = (PACKET / "rebuild-clean-2.sha256").read_bytes()
        self.assertEqual(first, second)
        for line in first.decode().splitlines():
            digest, relative = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), digest)

    def test_existing_exact_copy_is_separate_and_unchanged(self):
        paths = [ROOT / "research/byte-windows.json"]
        paths += sorted((ROOT / "research/byte-windows").glob("*.json"))
        overlaps = []
        for path in paths:
            registry = json.loads(path.read_text())
            for window in registry["windows"]:
                if window["start"] < END and window["end"] > START:
                    overlaps.append((path, window))
                self.assertNotEqual(window.get("evidence"), str(PACKET.relative_to(ROOT)) + "/records.json")
        self.assertEqual(len(overlaps), 1)
        path, window = overlaps[0]
        self.assertEqual(path, ROOT / "research/byte-windows/exact-copies.json")
        self.assertEqual(window["id"], "node115-xcopy-5a57c90")
        self.assertEqual(window["component"], "transport")
        self.assertEqual((window["start"], window["end"]), (START, END))
        strict = json.loads((ROOT / window["evidence"]).read_text())
        rec = next(r for r in strict["records"] if r["start"] == START)
        self.assertEqual((rec["end"], rec["bytes"]), (END, 121))
        self.assertEqual(rec["equal_non_relocation_bytes"], 101)
        self.assertEqual(rec["non_relocation_bytes"], 101)
        self.assertTrue(rec["relocation_qualified"])
        self.assertNotEqual(rec["source_body_sha256"], "dfcf1f527375db1e94f1d50559c52ed9825a0624188a3343f1d16656c37b4915")

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertTrue(lines)
        listed = set()
        for line in lines:
            digest, relative = line.split("  ", 1)
            listed.add(relative)
            self.assertEqual(hashlib.sha256((PACKET / relative).read_bytes()).hexdigest(), digest)
        actual = {
            str(p.relative_to(PACKET))
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, actual)


if __name__ == "__main__":
    unittest.main()
