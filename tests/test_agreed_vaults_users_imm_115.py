"""agreed_vaults_moves.users: a rip-relative operand followed by an immediate is still a user."""
import importlib.util
from pathlib import Path
import struct
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'


def load():
    sys.modules.setdefault('equiv', types.SimpleNamespace(Image=object))
    spec = importlib.util.spec_from_file_location('agreed_vaults_moves', PACKET / 'agreed_vaults_moves.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ins(op, at, target, imm=b''):
    return op + struct.pack('<i', target - (at + len(op) + 4 + len(imm))) + imm


CODE = b''.join([
    ins(b'\x80\x3d', 0x1000, 0x2000, b'\x01'),               # cmp byte ptr [rip+x], 1
    b'\x90' * 9,
    ins(b'\x81\x3d', 0x1010, 0x2000, struct.pack('<i', 7)),  # cmp dword ptr [rip+x], 7
    b'\x90' * 6,
    ins(b'\x48\x8d\x3d', 0x1020, 0x2000),                    # lea rdi, [rip+x]
    b'\x90' * 9])


class Image:
    sec = [{'name': '.text', 'address': 0x1000, 'size': len(CODE)}]
    rel = {}
    frames = {0x1000: 0x1010, 0x1010: 0x1020, 0x1020: 0x1030}

    def read(self, at, size):
        return CODE[at - 0x1000:at - 0x1000 + size]

    def refs(self, f):
        return None, [(2 if f < 0x1020 else 3, 'd', 0x2000, None)]


class UsersWithImmediate(unittest.TestCase):
    def test_immediate_forms_are_users(self):
        self.assertEqual(load().users(Image(), {0x2000})[0x2000], {0x1000, 0x1010, 0x1020})


if __name__ == '__main__':
    unittest.main()
