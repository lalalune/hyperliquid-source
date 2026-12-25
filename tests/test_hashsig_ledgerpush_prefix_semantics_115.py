#!/usr/bin/env python3
"""Mandatory-prefix order and m128 alignment (#115).

The last of 66/F2/F3 is the mandatory SSE prefix.
hash_signature_record's helper claimed F2/F3 wins over 66 in
either order, so f2 66 0f db (pand) and f3 66 0f 74 (pcmpeqb)
fell through unmodelled; ledger_push kept only p66/rep
booleans, so f2 66 0f 10 (movupd) decoded as movsd, 66 f2
0f 70 as pshufd instead of pshuflw, f3 66 0f bc (bsf) as
tzcnt, and 66 f2 0f 76 / 66 f2 0f 2e (#UD) as pcmpeqd /
ucomisd.  Its legacy-SSE m128 sources also loaded any
address; they must be 16-byte aligned (#GP otherwise).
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
    def test_66_last_executes_pand_pcmpeqb_pmovmskb(self):
        # 66 0f db c1 pand control; f2/f3 before the 66 do not
        # change it, because the 66 is last.
        for code in ("660fdbc1", "f2660fdbc1", "f3660fdbc1"):
            machine = hashsig_machine(code)
            machine.step()
            self.assertEqual(machine.xmm[0],
                             bytes(a & b for a, b in zip(range(16), [0xFF, 0x0F] * 8)))
        machine = hashsig_machine("f3660f74c1")  # pcmpeqb xmm0, xmm1
        machine.step()
        self.assertEqual(machine.xmm[0],
                         bytes(0xFF if a == b else 0
                               for a, b in zip(range(16), [0xFF, 0x0F] * 8)))
        machine = hashsig_machine("f2660fd7c1")  # pmovmskb eax, xmm1
        machine.step()
        self.assertEqual(machine.get(0, 32), 0x5555)

    def test_rep_last_and_lock_addrsize_refused(self):
        # 66 f2 0f db / 66 f3 0f 74 are #UD; F0 is #UD and 67
        # truncates the address on these forms.
        for code in ("66f20fdbc1", "66f30f74c1", "f0660fdbc1",
                     "67660fdbc1", "66f20fd7c1"):
            machine = hashsig_machine(code)
            with self.assertRaises(HASHSIG.cpu.ToolError):
                machine.step()
            self.assertEqual(machine.xmm[0], bytes(range(16)))


class LedgerPushMandatoryPrefix(unittest.TestCase):
    def test_last_prefix_selects_form(self):
        cases = {
            "f2660f10c1": ("movupd", 128),   # not movsd
            "66f20f10c1": ("movsd", 64),
            "f30f10c1": ("movss", 32),
            "f3660f28c1": ("movapd", 128),   # not refused
            "66f30f6fc1": ("movdqu", 128),
            "f3660f6fc1": ("movdqa", 128),
            "66f20f70c11b": ("pshuflw", 128),  # not pshufd
            "f2660f70c11b": ("pshufd", 128),
            "66f30fbcc1": ("tzcnt", 16),
            "f2660f5cc1": ("subpd", 128),    # not subsd
            "66f20f5cc1": ("subsd", 64),
            "f2660f57c1": ("xorpd", 128),
        }
        for code, (op, width) in cases.items():
            ins = decode(code)
            self.assertEqual((ins.op, ins.width), (op, width), code)

    def test_rep_last_ud_and_bsf_not_tzcnt(self):
        # #UD forms and the unmodelled bsf must be refused, not
        # executed as the 66/F3 form the booleans suggested.
        for code in ("66f20f76c1", "66f20f2ec1", "66f30f28c1",
                     "f3660fbcc1", "f20fdbc1", "f30fdbc1"):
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
        arena = machine.arena(0x1000)
        machine.store(arena.base, 8, 0x1122334455667788)
        machine.store(arena.base + 8, 8, 0x99AABBCCDDEEFF00)
        aligned = ("m", None, None, 1, arena.base, False, 128)
        self.assertEqual(machine.xrd128(aligned),
                         [0x1122334455667788, 0x99AABBCCDDEEFF00])
        unaligned = ("m", None, None, 1, arena.base + 1, False, 128)
        with self.assertRaises(LEDGER.Unmodelled):
            machine.xrd128(unaligned)


if __name__ == "__main__":
    unittest.main()
