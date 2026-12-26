import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115 as blake2f  # noqa: E402
import evm_keccak_ripemd_115 as keccak  # noqa: E402

A = (0x11111111, 0x22222222, 0x33333333, 0x44444444)
B = (0x55555555, 0x66666666, 0x77777777, 0x88888888)
# Native SHA-NI results for dst=A, src=B (gcc -msha intrinsics).
EXPECTED = {
    "sha1msg1": (0x66666666, 0xAAAAAAAA, 0x22222222, 0x66666666),
    "sha1msg2": (0xEEEEEEEE, 0xEEEEEEEE, 0xAAAAAAAA, 0x66666666),
    "sha1nexte": (0x55555555, 0x66666666, 0x77777777, 0x99999999),
}
CODES = {"sha1msg1": "0f38c9ca", "sha1msg2": "0f38caca", "sha1nexte": "0f38c8ca"}


def pack(dwords):
    return sum(x << (32 * i) for i, x in enumerate(dwords))


def lanes(value):
    return tuple((value >> (32 * i)) & 0xFFFFFFFF for i in range(4))


class Image:
    def relative(self):
        return {}


def run(mod, code, dst=1, src=2, mem_at=None):
    row = mod.decode(lambda va, n: (code + bytes(16))[:n], 0x1000)
    m = mod.Machine(Image())
    m.xmm[dst] = pack(A)
    if src != dst:
        m.xmm[src] = pack(B)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if mem_at is not None:
        m.regs[0] = mod.HEAP_BASE + mem_at
        m.memory.write(mod.HEAP_BASE + mem_at, 8, pack(B) & (1 << 64) - 1)
        m.memory.write(mod.HEAP_BASE + mem_at + 8, 8, pack(B) >> 64)
    nxt = m.step(row)
    return row.op, nxt, lanes(m.xmm[dst]), (m.cf, m.zf, m.sf, m.of, m.pf)


class Sha1MsgNexteTest(unittest.TestCase):
    def test_register_forms(self):
        for mod in (keccak, blake2f):
            for op, hx in CODES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    got_op, nxt, out, flags = run(mod, bytes.fromhex(hx))
                    self.assertEqual(got_op, op)
                    self.assertEqual(nxt, 0x1004)
                    self.assertEqual(out, EXPECTED[op])
                    self.assertEqual(flags, (True,) * 5)

    def test_memory_and_misaligned(self):
        for mod in (keccak, blake2f):
            for op, hx in CODES.items():
                code = bytes.fromhex(hx[:6] + "08")  # modrm: [rax]
                for at in (0, 1):
                    with self.subTest(mod=mod.__name__, op=op, at=at):
                        _, _, out, _ = run(mod, code, mem_at=at)
                        self.assertEqual(out, EXPECTED[op])

    def test_dest_equals_src(self):
        # dst=src=A: msg1 lanes xor A with itself shifted; nexte adds
        # ROTL30(A[3]) to A[3]; msg2 per the chained formula.
        want = {
            "sha1msg1": (0x22222222, 0x66666666, 0x22222222, 0x66666666),
            "sha1msg2": (0xFFFFFFFF, 0x66666666, 0x22222222, 0xEEEEEEEE),
            "sha1nexte": (0x11111111, 0x22222222, 0x33333333, 0x55555555),
        }
        for mod in (keccak, blake2f):
            for op, hx in CODES.items():
                code = bytes.fromhex(hx[:6] + "c9")  # xmm1, xmm1
                with self.subTest(mod=mod.__name__, op=op):
                    _, _, out, _ = run(mod, code, dst=1, src=1)
                    self.assertEqual(out, want[op])

    def test_rex_extended_registers(self):
        for mod in (keccak, blake2f):
            code = bytes.fromhex("4d0f38c9ca")  # sha1msg1 xmm9, xmm10
            _, nxt, out, _ = run(mod, code, dst=9, src=10)
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(out, EXPECTED["sha1msg1"])

    def test_mandatory_prefixes_rejected(self):
        for mod in (keccak, blake2f):
            for prefix in ("66", "f2", "f3"):
                for hx in CODES.values():
                    code = bytes.fromhex(prefix + hx)
                    with self.subTest(mod=mod.__name__, code=code.hex()):
                        with self.assertRaises(mod.EvidenceError):
                            mod.decode(lambda va, n: (code + bytes(16))[:n], 0x1000)

    def test_sibling_punpckldq_unchanged(self):
        for mod in (keccak, blake2f):
            op, _, out, _ = run(mod, bytes.fromhex("660f62ca"))
            self.assertEqual(op, "punpckldq")
            self.assertEqual(out, (0x11111111, 0x55555555, 0x22222222, 0x66666666))


if __name__ == "__main__":
    unittest.main()
