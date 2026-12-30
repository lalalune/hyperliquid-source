import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50"
START = 0x5A5BA50
END = 0x5A5BACB
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CONTROL_LENGTHS = {
    "codegen-units=8": 128,
    "codegen-units=16": 128,
    "feature no_unwind: remove the opaque first-drop panic edge": 103,
    "feature plain_sender: split Tx and channel-Arc cleanup": 175,
}


class CompositeDrop5A5BA50(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location(
            "composite_drop_5a5ba50_rebuild", PACKET / "rebuild.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_archived_candidate_is_extent_negative(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        self.assertEqual(hashlib.sha256(mod.TARGET.read_bytes()).hexdigest(), TARGET_SHA256)
        cmp = mod.check()
        self.assertEqual(cmp["candidate_bytes"], 128)
        self.assertEqual(cmp["target_bytes"], 123)
        self.assertEqual(cmp["common_prefix_equal_bytes"], 8)
        self.assertEqual(cmp["shorter_prefix_bytes"], 123)
        self.assertEqual(cmp["raw_equal_bytes_in_shorter_prefix"], 57)
        self.assertFalse(cmp["extent_match"])
        self.assertFalse(cmp["relocation_qualified"])

    def test_records_controls_and_independent_target_relocations(self):
        doc = json.loads((PACKET / "records.json").read_text())
        rec = doc["record"]
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["status"], "negative-extent-mismatch-no-registration")
        self.assertEqual((rec["start"], rec["end"], rec["source_length"]), (START, END, 128))
        self.assertEqual(rec["outer_size_bytes"], 128)
        self.assertEqual(rec["source_body_sha256"], "a301a8096fbc4db2020987a1a43d6f3e96b58961b6fdc86194e7c09d1c8a1b1d")
        self.assertEqual({c["name"]: c["source_length"] for c in rec["controls"]}, CONTROL_LENGTHS)
        self.assertEqual([c["comparison"]["raw_equal_bytes_in_shorter_prefix"] for c in rec["controls"]], [57, 57, 52, 13])
        self.assertTrue(all(not c["same_length"] for c in rec["controls"]))
        self.assertEqual([r["offset"] for r in rec["relocations"]], [8, 28, 37, 56, 89, 98, 110, 118, 124])
        target_relocs = rec["target_relocations"]
        self.assertEqual([r["offset"] for r in target_relocs], [8, 28, 37, 56, 84, 93, 105, 113, 119])
        self.assertEqual([r.get("direct_call") for r in target_relocs], [
            0x5A3B0B0, None, 0x5A3AAF0, 0x5A56E20, None, 0x5A3AAF0, 0x5A56E20, 0x63F0A50, None,
        ])
        self.assertEqual([r["got_slot"] for r in target_relocs if "got_slot" in r], [0x64E6EB0, 0x64E6EB0, 0x64DF4C0])
        self.assertEqual(len(rec["direct_callers"]), 3)
        self.assertEqual({r["caller_fde"] for r in rec["caller_attribution"]}, {0x5A35480, 0x5A79040})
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

    def test_no_registry_overlap_or_gate_claim(self):
        paths = [ROOT / "research/byte-windows.json"]
        paths += sorted((ROOT / "research/byte-windows").glob("*.json"))
        captures = []
        for path in paths:
            registry = json.loads(path.read_text())
            for window in registry["windows"]:
                if window["id"] == "node115-fp-transport-forward-capture-5a5ba50":
                    # The later transport registration must match the independent consensus closure.
                    captures.append(path)
                    self.assertEqual((window["start"], window["end"]), (START, END))
                    proof = "research/work-items/RE-012-i3911-forward-capture/"
                    orig = window
                    while isinstance(orig, dict) and orig.get("evidence") != proof + "records.json" and "prior_candidate" in orig:
                        orig = orig["prior_candidate"]
                        self.assertEqual((orig["start"], orig["end"], orig["target_body_sha256"]),
                                         (window["start"], window["end"], window["target_body_sha256"]))
                    self.assertEqual(orig["evidence"], proof + "records.json")
                    source = orig["source"]
                    self.assertEqual(source["path"], proof + "rebuilt.bin")
                    at = source["offset"]
                    body = (ROOT / source["path"]).read_bytes()[at:at + END - START]
                    self.assertEqual(len(body), END - START)
                    self.assertEqual(hashlib.sha256(body).hexdigest(), source["body_sha256"])
                    independent = PACKET.parent / "RE-008-i3926-in-msg-drop-5a5ba50"
                    self.assertEqual(body, (independent / "bodies.bin").read_bytes())
                    continue
                self.assertFalse(window["start"] < END and window["end"] > START, (path, window["id"]))
                self.assertNotEqual(window.get("evidence"), str(PACKET.relative_to(ROOT)) + "/records.json")

        self.assertEqual(captures, [ROOT / "research/byte-windows/fp-transport.json"])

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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-composite-drop-5a5ba50/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'candidate.objdump', 'links-up/Cargo.toml', 'links-up/src/lib.rs', 'offline.log', 'rebuild-clean-1.sha256', 'rebuild-clean-2.log', 'rebuild-clean-2.sha256', 'rebuild.py', 'rebuilt.hex', 'records.json', 'sender-arc-up/Cargo.toml', 'sender-arc-up/src/lib.rs', 'src/main.rs', 'target.objdump'])


if __name__ == "__main__":
    unittest.main()
