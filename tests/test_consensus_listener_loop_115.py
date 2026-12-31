"""Connection poll and teardown comparison controls."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-listener-loop"
spec = importlib.util.spec_from_file_location("listener_loop_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ListenerLoop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.u.load_target()
        cls.doc = json.loads((HERE / 'records.json').read_text())
        cls.source = (HERE / 'object.bin').read_bytes()

    def test_reference(self):
        v.verify(self.target, self.source, self.doc)

    def test_extents(self):
        for va, (size, _) in v.FRAMES.items():
            body = self.target.body(va, size)
            for bad in (body[:-1], body + b'\x90'):
                with self.assertRaisesRegex(ValueError, 'frame extent'):
                    v.inspect(va, bad)

    def corrupt(self, start, pc):
        raw = bytearray(self.target.body(start, v.FRAMES[start][0]))
        raw[pc - start] ^= 1
        with self.assertRaises(ValueError):
            v.inspect(start, bytes(raw))

    def test_rearm_and_closed_receiver(self):
        for pc in (0x2af932c + 1, 0x2af93b6 + 1, 0x2af93c2 + 1):
            self.corrupt(v.POLL, pc)

    def test_count_and_unlock(self):
        for pc in (0x2af97bb + 3, 0x2af97bf + 3, 0x2af97ca, 0x2af97e0 + 1):
            self.corrupt(v.POLL, pc)

    def test_cancellation(self):
        self.corrupt(v.DROP, 0x2aa96b7 + 3)

    def test_metered_sender(self):
        for pc in (0x2ceda50, 0x2cedc1a):
            self.corrupt(v.SEND, pc)

    def test_compiler_extent(self):
        with self.assertRaises(ValueError):
            v.verify(self.target, self.source[:-1], self.doc)

    def test_manifest(self):
        records = (HERE / "MANIFEST.sha256").read_text().splitlines()
        expected = sorted(f'{v.sha256(p.read_bytes()).hexdigest()}  {p.name}' for p in HERE.iterdir()
                          if p.is_file() and p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(records), expected)
