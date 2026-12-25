#!/usr/bin/env python3
"""Mandatory-prefix order and m128 alignment (#115).

F2/F3 is the mandatory SSE prefix in front of or behind a 66, and of
F2 and F3 the last one wins (run natively on x86-64).  ledger_push
tested p66 first, so 66 f2 0f 70 decoded as pshufd instead of
pshuflw, and 66 f2 0f 76 / 66 f2 0f 2e (#UD) as pcmpeqd / ucomisd.
Its legacy-SSE m128 sources also loaded any address; they must be
16-byte aligned (#GP otherwise).
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HASHSIG = load("hash_signature_record_115")
LEDGER = load("ledger_push_115")
VA = 0x1000


class FakeImage:
    """Minimal image: decode() over the byte string, no ELF sections."""

    def __init__(self, cpu, code):
        self.cpu = cpu
        self.data = code.ljust(32, b"\x90")
        self.cache = {}
        self.slots = {}
        self.note_target = -1
        self.panic_targets = set()

    def fetch(self, va):
        return self.cpu.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def hashsig_machine(hexbytes):
    machine = HASHSIG.Machine(FakeImage(HASHSIG.cpu, bytes.fromhex(hexbytes)), {}, {})
    machine.pc = VA
    machine.xmm[0] = bytes(range(16))
    machine.xmm[1] = bytes([0xFF, 0x0F] * 8)
    return machine


def decode(hexbytes):
    return LEDGER.decode_one(bytes.fromhex(hexbytes) + b"\x90" * 8, 0, VA)


class HashSigMandatoryPrefix(unittest.TestCase):
    def test_66_executes_pand(self):
        machine = hashsig_machine("660fdbc1")
        machine.step()
        self.assertEqual(machine.xmm[0],
                         bytes(a & b for a, b in zip(range(16), [0xFF, 0x0F] * 8)))

    def test_f2_f3_with_66_refused_in_either_order(self):
        for code in ("66f20fdbc1", "f2660fdbc1", "66f30f74c1", "f3660f74c1", "66f20fd7c1"):
            machine = hashsig_machine(code)
            with self.assertRaises(HASHSIG.cpu.ToolError, msg=code):
                machine.step()
            self.assertEqual(machine.xmm[0], bytes(range(16)))


class LedgerPushMandatoryPrefix(unittest.TestCase):
    def test_mandatory_prefix_selects_form(self):
        cases = {
            "f2660f10c1": ("movsd", 64),
            "66f20f10c1": ("movsd", 64),
            "f30f10c1": ("movss", 32),
            "660f28c1": ("movapd", 128),
            "66f30f6fc1": ("movdqu", 128),
            "f3660f6fc1": ("movdqu", 128),
            "66f20f70c11b": ("pshuflw", 128),  # not pshufd
            "f2660f70c11b": ("pshuflw", 128),
            "66f30fbcc1": ("tzcnt", 16),
            "f2660f5cc1": ("subsd", 64),
            "66f20f5cc1": ("subsd", 64),
            "660f57c1": ("xorpd", 128),
        }
        for code, (op, width) in cases.items():
            ins = decode(code)
            self.assertEqual((ins.op, ins.width), (op, width), code)

    def test_undefined_forms_refused(self):
        for code in ("66f20f76c1", "66f20f2ec1", "66f30f28c1",
                     "f3660f28c1", "f20fdbc1", "f30fdbc1"):
            with self.assertRaises(LEDGER.EvidenceError, msg=code):
                decode(code)

    def test_convert_widths_ignore_66_before_f2(self):
        ins = decode("66f20f2ac1")  # cvtsi2sd xmm0, ecx (r/m32)
        self.assertEqual((ins.op, ins.width, ins.ops[1][2]), ("cvtsi2sd", 32, 32))
        ins = decode("66f2480f2ac1")  # REX.W: r/m64
        self.assertEqual((ins.op, ins.width, ins.ops[1][2]), ("cvtsi2sd", 64, 64))
        ins = decode("66f20f2cc1")  # cvttsd2si eax, xmm1
        self.assertEqual((ins.op, ins.width, ins.ops[0][2]), ("cvttsd2si", 32, 32))

    def test_pmovmskb_memory_source_refused(self):
        with self.assertRaises(LEDGER.EvidenceError):
            decode("660fd700")  # pmovmskb eax, [rax] is #UD
        self.assertEqual(decode("660fd7c1").op, "pmovmskb")

    def test_m128_source_alignment(self):
        machine = LEDGER.Machine(None, [])
        arena = machine.arena(0x1000, strict=False)
        aligned = ("m", None, None, 1, arena.base, False, 128)
        self.assertEqual(machine.xrd128(aligned), [0, 0])
        unaligned = ("m", None, None, 1, arena.base + 1, False, 128)
        with self.assertRaises(LEDGER.Unmodelled):
            machine.xrd128(unaligned)


if __name__ == "__main__":
    unittest.main()
