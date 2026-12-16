import os
"""RE-010. Arm 89 guards, activation, scaling, and formatter corruption checks."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-node115-trailing-stop-handler"
SPEC = importlib.util.spec_from_file_location("trailing_stop_handler_115", HERE / "verify.py")
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class TrailingStop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = h.d.read_target(h.d.NODE.read_bytes())
        cls.packet = json.loads((HERE / "records.json").read_text())
        cls.raw = bytes.fromhex((HERE / "rebuilt.hex").read_text())

    def test_trace_pairs_and_guard_order(self):
        h.verify()
        events = self.packet["results"]
        self.assertEqual(len(events), 88)
        self.assertEqual(sum(bool(r["request"]) for r in events[:86]), 40)
        self.assertEqual({r["status"] for r in events},
                         {0xdf, 0x104, 0x158, 0xac, 0x6a, 0x62, 0xad, 0xb0, 0xde, 0x13b,
                          0x195, 0x159, 0x1a2})
        for event in events:
            calls = event["calls"]
            if "activation" in calls and ("percent" in calls or "price" in calls):
                last = "price" if "price" in calls else "percent"
                self.assertLess(calls.index("activation"), calls.index(last))
            if event["request"]:
                self.assertEqual(calls[-1], "exchange")
                self.assertEqual(len(event["request"]), 7)
        for start in [0x274b760, 0x57c70c0]:
            self.assertEqual(self.packet["anchors"][hex(start)]["unreached"], [])

    def test_formatter_calls_and_data(self):
        body = h.function(self.node, h.FMT)
        fields = self.packet["records"][0]["relocations"]
        self.assertEqual(len(fields), 8)
        for field in fields:
            corrupt = bytearray(body)
            corrupt[field["offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "formatter operand"):
                h.formatter(self.node, self.raw, corrupt, fields)
        altered = fields.copy()
        altered[1] = dict(fields[1], format_bytes="00"*8)
        with self.assertRaisesRegex(ValueError, "format data"):
            h.formatter(self.node, self.raw, body, altered)
        corrupt = bytearray(self.raw)
        corrupt[0] ^= 1
        with self.assertRaisesRegex(ValueError, "instructions"):
            h.formatter(self.node, corrupt, body, fields)
        with self.assertRaisesRegex(ValueError, "digest"):
            h.d.read_target(self.raw)

    def test_relocated_price_copies(self):
        for direct, timed in [(0x28b5a70, 0x518e370), (0x274b760, 0x57c70c0)]:
            with self.assertRaisesRegex(ValueError, "timed destination"):
                h.paired(self.node, direct, timed, {0x277e390: 0x277e390})

    def test_reject_changes_in_each_handler(self):
        # Mutate the side inversion before the final exchange call, preserving
        # the instruction boundary. Each input must reach the argument check.
        case = next(h.oracle.vectors())
        image = h.oracle.c.cpu.Image(bytearray(self.node.blob))
        for start, xor in [(h.oracle.DIRECT, 0x285de26), (h.oracle.TIMED, 0x514a998)]:
            index = image.file_offset(xor)
            self.assertEqual(image.data[index:index+2], b"\x34\x01")
            image.data[index+1] = 0
            with self.assertRaises(ValueError):
                h.oracle.probe(image, start, case)
            image.data[index+1] = 1



class ActionDispatchTrailingStop115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-trailing-stop-handler', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _B(bytes):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.operands(_B(b'\xc3'), True)
        with self.assertRaises(ValueError):
            tool.build(_S('/nonexistent'))
        with self.assertRaises(ValueError):
            tool.verify(write=1)
        self.assertEqual(tool.operands(b'\xc3', 0), {})

