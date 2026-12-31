"""Unprofiled sequence registration and delivery comparison."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-008-i3926-sequence-worker"
spec = importlib.util.spec_from_file_location("sequence_worker_115", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class SequenceWorker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body, cls.rows = v.check_target()
        cls.source = (HERE / "object.bin").read_bytes()
        cls.records = json.loads((HERE / "records.json").read_text())

    def altered(self, pc, change):
        rows = copy.deepcopy(self.rows)
        block, = [trace for trace in rows if pc in trace]
        self.assertNotEqual(block[pc], change)
        block[pc] = change
        with self.assertRaises(ValueError):
            v.route(*rows)

    def test_registration_uses_sequence_pointer(self):
        self.altered(0x5a7d79d, "mov qword ptr [rsp + 0x160], rax")
        self.altered(0x4fbb4d5, "mov rax, qword ptr [rdi + 8]")

    def test_saturation_after_registration(self):
        self.altered(0x5a7d7d0, "cmove rcx, rax")

    def test_wrapper_passes_bundle(self):
        self.altered(0x4f1e345, "mov rdi, rdx")

    def test_limit_is_exclusive(self):
        self.altered(0x4fbb535, "cmp qword ptr [rbx + 0x20], 0xf4240")
        self.altered(0x4fbb53d, "jae 0x4fbb565")

    def test_insert_destination(self):
        self.altered(0x4fbb560, "call 0x4ef8241")

    def test_recorded_comparison(self):
        v.verify(self.source, self.records)

    def test_object_corruption(self):
        for value in (self.source[:-1], self.source + b'\0', bytes([self.source[0] ^ 1]) + self.source[1:]):
            with self.assertRaises(ValueError):
                v.verify(value, self.records)

    def test_both_wakes_required(self):
        rows = self.rows[0].copy()
        rows[0x5a7da2e] = 'nop'
        with self.assertRaises(ValueError):
            v.events(rows)
