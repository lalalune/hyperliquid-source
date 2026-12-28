"""Retained-output controls for the current #115 Listener::bind rebuild."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-listen-bind-current"
SPEC = importlib.util.spec_from_file_location("listen_bind_current", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class ListenBindCurrentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((PACKET / "records.json").read_text())
        cls.raw = (PACKET / "rebuilt.bin").read_bytes()

    def test_target_and_source_extents_remain_distinct(self):
        self.assertEqual(self.report["target_sha256"], VERIFY.SHA256)
        self.assertEqual(self.report["prior_source_size"], 2550)
        self.assertEqual(self.report["current_source_size"], 2429)
        self.assertEqual(self.report["source_size_delta"], -121)
        self.assertEqual(len(self.raw), 2 * 2429)
        self.assertEqual(self.raw[:2429], self.raw[2429:])
        self.assertEqual(
            [entry["start"] for entry in self.report["records"]],
            list(VERIFY.BIND),
        )
        for entry, target_size in zip(self.report["records"], (2727, 2722), strict=True):
            self.assertEqual(entry["end"] - entry["start"], target_size)
            self.assertEqual(entry["source_size"], 2429)
            self.assertIsNone(entry["comparison"])
            self.assertEqual(
                hashlib.sha256(bytes.fromhex(entry["target"])).hexdigest(),
                entry["target_body_sha256"],
            )
            self.assertEqual(
                hashlib.sha256(self.raw[entry["source_offset"]:entry["source_offset"] + 2429]).hexdigest(),
                entry["source_body_sha256"],
            )

    def test_registry_retains_both_extent_mismatch_records(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-node-runtime.json").read_text())
        windows = {
            window["start"]: window
            for window in shard["windows"]
            if window["id"] in {
                "node115-fp-listen-bind-2a64130",
                "node115-fp-listen-bind-2b905a0",
            }
        }
        self.assertEqual(set(windows), set(VERIFY.BIND))
        for pc, entry in zip(VERIFY.BIND, self.report["records"], strict=True):
            window = windows[pc]
            self.assertNotIn("comparison_mode", window)
            self.assertEqual(window["source"]["length"], window["end"] - pc)
            self.assertEqual(window["evidence"], "research/work-items/RE-012-i3927-listener-bind-polls/records.json")
            window = window["prior_candidate"]
            self.assertEqual(window["comparison_mode"], "extent-mismatch")
            self.assertEqual(window["evidence"], "research/work-items/RE-012-node115-listen-bind-current/records.json")
            self.assertEqual(window["source"]["path"], "research/work-items/RE-012-node115-listen-bind-current/rebuilt.bin")
            self.assertEqual(window["source"]["encoding"], "binary")
            self.assertEqual(window["source"]["offset"], entry["source_offset"])
            self.assertEqual(window["source"]["length"], 2429)
            self.assertEqual(window["source"]["body_sha256"], entry["source_body_sha256"])
            self.assertNotIn("relocations", window)

    def test_saved_output_corruption_controls(self):
        saved = VERIFY.serialize(self.report)
        self.assertEqual(
            VERIFY.negative_controls(self.report, self.raw, saved, self.raw),
            3,
        )
        VERIFY.check_saved(self.report, self.raw, saved, self.raw)

    def test_each_saved_source_copy_is_bound_to_its_own_offset(self):
        for entry in self.report["records"]:
            body = self.raw[entry["source_offset"]:entry["source_offset"] + 2429]
            changed = bytes([body[0] ^ 1]) + body[1:]
            self.assertNotEqual(
                hashlib.sha256(changed).hexdigest(),
                entry["source_body_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
