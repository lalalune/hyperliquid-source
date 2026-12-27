"""Offline controls for the connected order-book clone family."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-i3915-level-clone-family"
SPEC = importlib.util.spec_from_file_location("level_clone_family", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class LevelCloneFamily(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.binary = (PACKET / "bodies.bin").read_bytes()
        cls.records = json.loads((PACKET / "records.json").read_bytes())

    def test_replay(self):
        v.check(self.target, self.binary, self.records)

    def test_wrong_child_even_when_call_operand_is_masked(self):
        original = self.target.body
        for parent, at, dest, role in v.EDGES:
            def redirect(va, length):
                body = original(va, length)
                if va != parent:
                    return body
                changed = bytearray(body)
                other = 0x58563D0 if dest == 0x584E7A0 else 0x584E7A0
                struct.pack_into("<i", changed, at, other - (va + at + 4))
                return bytes(changed)

            with self.subTest(role=role), patch.object(self.target, "body", redirect):
                with self.assertRaisesRegex(ValueError, "^" + role + "$"):
                    v.check(self.target, self.binary, self.records)

    def test_all_six_frame_identities_matter(self):
        for i in range(6):
            rows = list(self.records)
            rows[i] = dict(rows[i], unwind="0" * 16)
            with self.subTest(index=i), self.assertRaisesRegex(ValueError, "^unwind"):
                v.check(self.target, self.binary, rows)

    def test_perp_and_spot_clone_paths(self):
        log = subprocess.check_output([sys.executable, "-B", str(PACKET / "routes.py")], cwd=ROOT)
        self.assertEqual(log.splitlines(), (PACKET / "routes.log").read_bytes().splitlines())
