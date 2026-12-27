"""Trace #115 execution history copy and release behavior on synthetic rows."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-history-ownership"
spec = importlib.util.spec_from_file_location("history_ownership", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "requires node #115")
class HistoryOwnership(unittest.TestCase):
    def test_capture(self):
        report = v.measure()
        events = report.pop("events")
        self.assertEqual(report, json.loads((PACKET / "sites.json").read_bytes()))
        self.assertEqual(events, [json.loads(s) for s in (PACKET / "events.jsonl").read_bytes().splitlines()])
        self.assertEqual(len(events), 41)
        self.assertEqual(events[3], [9, 9, -9, 5, 5, -5])
        self.assertEqual(events[4], [6, -6, 11, 12, -12, 7])

    def test_lost_temporary_marker(self):
        with patch.object(v, "MARK", 0):
            with self.assertRaisesRegex(ValueError, "copy and eviction confused"):
                v.measure()

    def test_delayed_release(self):
        trace = v.Trace(v.x.load_image())
        trace.events = [11, 12]
        with self.assertRaisesRegex(ValueError, "copy released late"):
            trace.release(11 | v.MARK, True)

    def test_eviction_cannot_drop_an_occupied_copy(self):
        trace = v.Trace(v.x.load_image())
        trace.events = [9]
        with self.assertRaisesRegex(ValueError, "copy and eviction confused"):
            trace.release(9 | v.MARK, False)


if __name__ == "__main__":
    unittest.main()
