"""Node #115 client timing and compiler control, RE-001 #3906."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3906-foundation-client-monitor"
packet = runpy.run_path(str(HERE / "replay.py"))


class ClientMonitor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet["uc"].load_target()

    def records(self):
        return json.loads((HERE / "records.json").read_text())

    def test_dispatch(self):
        self.assertEqual(packet["observe"](self.image), (HERE / "target.tsv").read_text())

    def test_dispatch_controls(self):
        def changed(pc):
            def body(a, n):
                raw = bytearray(self.image.body(a, n))
                if a <= pc < a+n:
                    raw[pc-a] ^= 1
                return bytes(raw)
            return body

        for address, why in [(0x1566442, "decision branch"), (0x1566F06, "restart reason"),
                             (0x1566623, "clock sites"), (0x1566440, "delay field"),
                             (0x156567F, "delay field"), (0x1565635, "decision branch")]:
            with self.subTest(pc=hex(address)):
                image = Mock(wraps=self.image, data=self.image.data, slots=self.image.slots)
                image.body.side_effect = changed(address)
                with self.assertRaisesRegex(ValueError, why):
                    packet["observe"](image)

    def test_compiler_control(self):
        report = packet["compare"](self.image, self.records())
        self.assertEqual(json.loads(json.dumps(report)), json.loads((HERE / "comparison.json").read_text()))
        for key, count in [("bound", 4), ("wildcard", 3)]:
            self.assertEqual(len(report[key]["start_calls"]), count)
            self.assertEqual(report[key]["monitor"]["object_size"], 6351)
            self.assertFalse(report[key]["monitor"]["same_code"])

    def test_bad_object(self):
        for key in ("raw", "calls", "frame", "fields"):
            with self.subTest(key=key):
                records = self.records()
                row = records["bound"]["monitor"]
                if key == "raw":
                    row[key] = row[key][:-2]
                elif key == "calls":
                    row[key][1][-1] = 0
                elif key == "frame":
                    row[key]["range"] -= 1
                else:
                    row[key].append(row[key][0])
                with self.assertRaises(ValueError):
                    packet["compare"](self.image, records)
