"""RE-001 #3906. Node #115 watch thresholds and cleanup edge controls."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3906-client-watch-scan"
packet = runpy.run_path(str(HERE / "replay.py"))


class WatchScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet["uc"].load_target()

    def test_replay(self):
        instructions, observation = packet["observe"](self.image)
        self.assertEqual(instructions, (HERE / "target.tsv").read_text())
        records = json.loads((HERE / "records.json").read_text())
        self.assertEqual(records["target_sha256"], packet["uc"].SHA256)
        for key in packet["MODES"]:
            observation[key] = packet["compare"](self.image, records[key])
        self.assertEqual(json.loads(json.dumps(observation)), json.loads((HERE / "comparison.json").read_text()))

    def test_threshold_and_iterator_mutations(self):
        for pc, offset in [(0x1566D68, 0), (0x1566D80, 8), (0x1566D8D, 3), (0x1566D97, 0),
                           (0x1566DA6, 3), (0x1566DB3, 0), (0x1566DBC, 0), (0x156708C, 3),
                           (0x1567687, 1), (0x156776A, 1)]:
            def body(a, n):
                raw = bytearray(self.image.body(a, n))
                if a == packet["MONITOR"]:
                    raw[pc - a + offset] ^= 1
                return bytes(raw)

            image = Mock(wraps=self.image, slots=self.image.slots, data=self.image.data)
            image.body.side_effect = body
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, hex(pc)):
                packet["observe"](image)

    def test_wrong_cleanup_for_error_restart(self):
        def frame(a):
            f = self.image.frame(a)
            if a != packet["MONITOR"]:
                return f
            return dict(f, sites=[(p, n, 0x1567676 - a if d == 0x156767B - a else d, k)
                                  for p, n, d, k in f["sites"]])

        image = Mock(wraps=self.image, slots=self.image.slots, data=self.image.data)
        image.frame.side_effect = frame
        with self.assertRaisesRegex(ValueError, "landing pad"):
            packet["observe"](image)

    def test_probe_corruption(self):
        for why in ("probe digest", "relocation bounds", "start relocation"):
            rows = json.loads((HERE / "records.json").read_text())["scaled"]
            monitor = rows["monitor"]
            if why == "probe digest":
                monitor["raw"] = "00" + monitor["raw"][2:]
            elif why == "relocation bounds":
                monitor["fields"].append(monitor["fields"][0])
            else:
                monitor["calls"][2][-1] += 1
            with self.subTest(why=why), self.assertRaisesRegex(ValueError, why):
                packet["compare"](self.image, rows)
