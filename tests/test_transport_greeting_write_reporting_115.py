import copy
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11360-greeting-write-reporting"
SPEC = importlib.util.spec_from_file_location("greeting_write_reporting_replay", PACKET / "replay.py")
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


class GreetingWriteReporting115Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.bodies = replay.retained()
        image = replay.target_image()
        first, end = image.exact_fde(replay.START)
        assert first == replay.START and end - first == replay.SIZE
        cls.target = image.read(replay.START, replay.SIZE)
        cls.relative = image.relative()

    def validate(self, report=None, bodies=None, target=None):
        replay.validate(
            self.report if report is None else report,
            self.bodies if bodies is None else bodies,
            self.target if target is None else target,
            self.relative,
        )

    def test_retained_packet_and_native_fields(self):
        self.validate()
        self.assertEqual(len(self.report["native"]["direct_calls"]), 7)
        self.assertEqual(self.report["native"]["observer"]["destination"], "0x47855c0")

    def test_every_selected_native_call_field_rejects_redirection(self):
        fields = replay.NOW_FIELDS + replay.SUB_FIELDS + [replay.OBSERVER_FIELD]
        for field in fields:
            with self.subTest(field=field):
                changed = bytearray(self.target)
                changed[field] ^= 1
                with self.assertRaises(ValueError):
                    replay.observe_native(bytes(changed), self.relative)

    def test_each_retained_body_rejects_corruption(self):
        for label in replay.VARIANTS:
            with self.subTest(label=label):
                changed = dict(self.bodies)
                raw = bytearray.fromhex(changed[label])
                raw[0] ^= 1
                changed[label] = raw.hex() + "\n"
                with self.assertRaises(ValueError):
                    self.validate(bodies=changed)

    def test_equal_extent_is_not_byte_identity(self):
        row = self.report["variants"]["reports-cgu1"]
        comparison = row["comparison"]
        self.assertEqual(row["size"], replay.SIZE)
        self.assertTrue(comparison["extent_equal"])
        self.assertFalse(comparison["raw_equal_body"])
        self.assertFalse(comparison["relocation_masked_equal_body"])
        self.assertEqual(comparison["raw_equal_bytes"], 306)
        self.assertEqual(comparison["equal_non_relocation_bytes"], 234)
        self.assertEqual(comparison["non_relocation_bytes"], 4275)

    def test_feature_symbol_delta_is_mandatory(self):
        changed = copy.deepcopy(self.report)
        changed["feature_delta"]["added_symbol_counts"] = {}
        with self.assertRaises(ValueError):
            self.validate(report=changed)

    def test_repeat_build_claim_rejects_corruption(self):
        changed = copy.deepcopy(self.report)
        changed["variants"]["reports-cgu1"]["repeat_relocations_equal"] = False
        with self.assertRaises(ValueError):
            self.validate(report=changed)

    def test_comparison_metrics_reject_inflation(self):
        changed = copy.deepcopy(self.report)
        changed["variants"]["reports-cgu1"]["comparison"]["raw_equal_bytes"] = replay.SIZE
        with self.assertRaises(ValueError):
            self.validate(report=changed)

    def test_fresh_build_must_equal_retained_packet(self):
        report = copy.deepcopy(self.report)
        bodies = copy.deepcopy(self.bodies)

        def run_main():
            fresh = (report, bodies, self.target, self.relative)
            with mock.patch.object(replay, "extract", return_value=fresh):
                with mock.patch.object(replay.sys, "argv", ["replay.py", "--build-root", "unused"]):
                    with mock.patch("builtins.print"):
                        replay.main()

        run_main()

        label = "reports-cgu1"
        raw = bytearray.fromhex(bodies[label])
        raw[0] ^= 1
        bodies[label] = raw.hex() + "\n"
        row = report["variants"][label]
        row["body_sha256"] = replay.sha(raw)
        row["repeat_body_sha256"] = row["body_sha256"]
        row["comparison"] = replay.comparison(raw, self.target, row["relocations"])
        self.validate(report=report, bodies=bodies)

        with self.assertRaisesRegex(ValueError, "fresh evidence differs"):
            run_main()


if __name__ == "__main__":
    unittest.main()
