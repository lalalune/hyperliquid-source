"""RE-010 #3924. Reject changes to either complete inner switch or its bindings."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-router-mode-guard"
SPEC = importlib.util.spec_from_file_location("mode_guard", PACKET / "verify.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class RouterModeGuard(unittest.TestCase):
    def test_fresh_rust_bodies(self):
        guard.run()

    def test_placement_and_controls(self):
        raw = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        self.assertEqual(len(raw), 8590)
        records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]
        self.assertEqual([r["name"] for r in records], ["direct", "timed"])
        node = guard.d.read_target(guard.d.NODE.read_bytes())
        for rec in records:
            name = rec["name"]
            off, length = rec["source_offset"], rec["source_bytes"]
            pos = node.offset(rec["start"])
            body, target = raw[off:off+length], node.blob[pos:pos+length]
            refs, jumps = rec["relocations"], rec["jumps"]
            args = [name, body, target, refs, jumps, rec]
            self.assertEqual(guard.check(*args), rec["comparison"])
            self.assertEqual(len(rec["changed_offsets"]), 5)
            self.assertEqual(len(refs), 98)
            for index in [*rec["changed_offsets"], guard.d.RECURSION_OFFSETS[name],
                          refs[0]["offset"], length - 1]:
                with self.subTest(root=name, index=index):
                    modified = bytearray(body)
                    modified[index] ^= 1
                    with self.assertRaises(ValueError):
                        guard.check(name, modified, *args[2:])
            with self.assertRaisesRegex(ValueError, "extent"):
                guard.check(name, body[:-1], *args[2:])
            with self.assertRaisesRegex(ValueError, "arm destinations"):
                guard.check(*args[:4], jumps[::-1], rec)
            swapped = [dict(r) for r in refs]
            swapped[0]["target_va"] = swapped[1]["target_va"]
            with self.assertRaisesRegex(ValueError, "bindings"):
                guard.check(name, body, target, swapped, jumps, rec)
            with self.assertRaisesRegex(ValueError, "operand binding"):
                guard.check(name, body, target, swapped, jumps, dict(rec, relocations=swapped))
