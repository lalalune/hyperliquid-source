import os
"""RE-010-node115-selector-limits, including mutations to all five guards and calls."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-selector-limits"
SPEC = importlib.util.spec_from_file_location("selector_limits_115", PACKET / "verify.py")
limits = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(limits)


class SelectorLimits(unittest.TestCase):
    def test_rebuild(self):
        limits.run(False)

    def test_all_comparisons_and_masked_call_controls(self):
        rows = json.loads((PACKET / "records.json").read_text())["records"]
        raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        self.assertEqual([r["index"] for r in rows], [2, 3, 4, 69, 81])
        self.assertEqual(sum(r["comparison"]["bytes"] for r in rows), 507)
        self.assertEqual(sum(r["comparison"]["raw_equal_bytes"] for r in rows), 491)
        with limits.switches.NODE.open("rb") as f:
            for row in rows:
                with self.subTest(index=row["index"]):
                    start, stop, pos = row["start"], row["end"], row["source_offset"]
                    body = raw[pos:pos + stop - start]
                    f.seek(row["file_offset"])
                    target = f.read(stop - start)
                    rel, = row["relocations"]
                    args = (body, rel, rel["target_va"])
                    limits.verify_body(start, target, *args)
                    code = limits.switches.decode(target, start)
                    comparisons = [i for i in code.values() if i.mnemonic == "cmp"]
                    self.assertEqual(len(comparisons), 3 if row["index"] >= 69 else 1)
                    for ins in comparisons:
                        failed = bytearray(target)
                        failed[ins.address - start + ins.size - 1] ^= 1
                        with self.assertRaisesRegex(ValueError, "body mismatch"):
                            limits.verify_body(start, failed, *args)
                    bad = bytearray(target)
                    bad[rel["offset"]] ^= 1
                    with self.assertRaisesRegex(ValueError, "callee mismatch"):
                        limits.verify_body(start, bad, *args)



class ActionDispatchSelectorLimits115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-010-node115-selector-limits', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        class _D(dict):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.source(object(), _S('x'))
        with self.assertRaises(ValueError):
            tool.landing(_D({}), True, True)
        with self.assertRaises(ValueError):
            tool.run(1)

