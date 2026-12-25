"""Standalone tests: pinned binding tables in verify_peer/user_state_value.

The two RE-008 binders read their byte-check tables and scalar
constants from rebindable module globals (user_state_value's
NAMES/CALLS/FIXED were even plain mutable dicts), so clearing or
rebinding them made bind() skip checks yet still emit the pinned
evidence. bind() now iterates private import-time snapshots and
pins scalars where read. Also: user_state_value render() crashed
raw with UnicodeEncodeError on a lone-surrogate str, and
verify_peer direct_calls/relative_relocations crashed raw with
StopIteration/struct.error on a missing .text / truncated section.

elf_index/fde_extents and artifacts are stubbed; read_va is faked
per module so bind() runs against the exact pinned bytes.
"""
import importlib.util
import struct
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name, filename):
    artifacts = types.ModuleType("artifacts")
    artifacts.ROOT = ROOT
    artifacts.check = lambda *a, **k: None
    artifacts.manifest_item = lambda *a, **k: {}
    elf_index = types.ModuleType("elf_index")
    elf_index.sections = lambda data: []
    elf_index.fde_extents = lambda data: []
    sys.modules["artifacts"] = artifacts
    sys.modules["elf_index"] = elf_index
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rel32(va, length, target):
    return struct.pack("<i", target - (va + length))


class UserStateValueTest(unittest.TestCase):
    def setUp(self):
        self.mod = _load("user_state_value_115",
                         "user_state_value_115.py")
        mod = self.mod
        image = {}
        for va, expect in mod.FIXED.items():
            image[va] = bytes.fromhex(expect)
        for va, (target, name) in mod.NAMES.items():
            image[va] = b"\x48\x8d\x35" + _rel32(va, 7, target)
            image[target] = name
        for va, target in mod.CALLS.items():
            image[va] = b"\xe8" + _rel32(va, 5, target)
        for va, prefix, length, target in mod.RIP:
            image[va] = prefix + _rel32(va, length, target)
        image[0x46EF580] = b"\x53\xb8\x14\x00\x00\x00" + b"\x90" * 10
        self.image = image
        mod.read_va = lambda data, va, size: image[va][:size]

    def test_bind_control_and_pinned_evidence(self):
        result = self.mod.bind(b"")
        self.assertEqual(result["value_serializer"], "0x3beac00")
        self.assertEqual(
            result["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")

    def test_tables_frozen_and_rebind_cannot_shrink_checks(self):
        mod = self.mod
        for table in (mod.NAMES, mod.CALLS, mod.FIXED):
            with self.assertRaises(TypeError):
                table.clear()
            with self.assertRaises(TypeError):
                table[0] = b"x"
        mod.NAMES = {}
        mod.CALLS = {}
        mod.FIXED = {}
        mod.RIP = ()
        mod.VALUE = 0
        mod.SHA256 = "forged"
        mod.U64_FORMAT = 0
        # Checks still run against the pinned bytes...
        result = mod.bind(b"")
        self.assertEqual(result["value_serializer"], "0x3beac00")
        self.assertNotEqual(result["sha256"], "forged")
        # ...and a tampered pinned byte is still refused.
        va = next(iter(self.image))
        self.image[va] = bytes([self.image[va][0] ^ 1]) + self.image[va][1:]
        with self.assertRaises(ValueError):
            mod.bind(b"")

    def test_render_refuses_lone_surrogate(self):
        with self.assertRaises(ValueError):
            self.mod.render({"x": "\ud800"})
        with self.assertRaises(ValueError):
            self.mod.render({"\udfff": 1})
        self.assertIn(b'"x": "ok"', self.mod.render({"x": "ok"}))


class VerifyPeerTest(unittest.TestCase):
    def setUp(self):
        self.mod = _load("verify_peer_115", "verify_peer_115.py")
        mod = self.mod
        image = {}
        for va, expect in mod.FIXED.items():
            image[va] = bytes.fromhex(expect)
        for va, prefix, length, target in mod.RIP_REFS:
            image[va] = prefix + _rel32(va, length, target)
        for va, target in mod.DIRECT_CALLS:
            image[va] = b"\xe8" + _rel32(va, 5, target)
        for va, text in mod.STRINGS.items():
            image[va] = text
        targets = (0x2AE094D, 0x2AE11AE, 0x2AE11BB, 0x2AE096D, 0x2AE099D)
        image[0x604058] = b"".join(
            struct.pack("<i", t - 0x604058) for t in targets)
        image[0x4593D0] = struct.pack("<d", 5.0)
        self.image = image
        mod.read_va = lambda data, va, size: image[va][:size]
        slots = dict(mod.SLOTS)
        mod.relative_relocations = lambda data: dict(slots)
        census = {
            0x2AE0920: [0x2ACD8C1, 0x2AD028B, 0x2AD17DB, 0x2AD42B3],
            0x2AE0100: [0x2ADACC4, 0x2ADEE64, 0x2AE097F],
            0x4FAC470: [],
        }
        mod.direct_calls = lambda data, target: list(census[target])

    def test_bind_control_and_rebind_cannot_shrink_checks(self):
        mod = self.mod
        result = mod.bind(b"")
        self.assertEqual(result["resume_table"]["table"], "0x604058")
        mod.STRINGS = {}
        mod.SLOTS = {}
        mod.FIXED = {}
        mod.RIP_REFS = ()
        mod.DIRECT_CALLS = ()
        mod.RESUME_TABLE = 0
        mod.RESUME_TARGETS = ()
        mod.VERIFY = 0
        mod.SHA256 = "forged"
        result = mod.bind(b"")
        self.assertNotEqual(result["sha256"], "forged")
        self.assertEqual(result["request"]["timeout_seconds"], 5.0)
        va = next(iter(self.image))
        self.image[va] = bytes([self.image[va][0] ^ 1]) + self.image[va][1:]
        with self.assertRaises(ValueError):
            mod.bind(b"")

    def test_direct_calls_missing_text_refused(self):
        mod = _load("verify_peer_115", "verify_peer_115.py")
        mod.sections = lambda data: []
        with self.assertRaises(ValueError):
            mod.direct_calls(b"\xe8\x00\x00\x00\x00", 0x1000)
        code = b"\xe8" + _rel32(0x1000, 5, 0x2000)
        mod.sections = lambda data: [{
            "name": ".text", "type": 1, "address": 0x1000,
            "offset": 0, "size": len(code)}]
        self.assertEqual(mod.direct_calls(code, 0x2000), [0x1000])

    def test_relative_relocations_truncated_refused(self):
        mod = _load("verify_peer_115", "verify_peer_115.py")
        mod.sections = lambda data: [{
            "name": ".rela.dyn", "type": 4, "address": 0,
            "offset": 0, "size": 24}]
        with self.assertRaises(ValueError):
            mod.relative_relocations(b"\x00" * 8)
        entry = struct.pack("<QQq", 0x5000, 8, 0x6000)
        self.assertEqual(mod.relative_relocations(entry),
                         {0x5000: 0x6000})


if __name__ == "__main__":
    unittest.main()
