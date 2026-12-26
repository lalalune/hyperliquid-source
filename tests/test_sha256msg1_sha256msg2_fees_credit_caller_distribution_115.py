import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_caller_115 as caller  # noqa: E402
import fees_credit_distribution_115 as dist  # noqa: E402

A = (0x11111111, 0x22222222, 0x33333333, 0x44444444)
B = (0x55555555, 0x66666666, 0x77777777, 0x88888888)
MSG1 = (0xD9999999, 0xCEEEEEEE, 0xC4444444, 0x39999999)
MSG2 = (0x66599999, 0x77999999, 0x33193CB4, 0x4426B79D)


def pack(dwords):
    return sum(x << (32 * i) for i, x in enumerate(dwords))


def lanes(value):
    return tuple((value >> (32 * i)) & 0xFFFFFFFF for i in range(4))


def run_caller(code, dst=1, src=2, mem=None, mem_at=0):
    row = caller.decode(lambda va, n: (code + bytes(16))[:n], 0x1000)
    m = caller.Machine(object())
    m.xmm[dst] = pack(A)
    if src != dst:
        m.xmm[src] = pack(B)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if mem is not None:
        m.regs[0] = caller.HEAP_BASE + mem_at
        m.memory.write(caller.HEAP_BASE, 8, pack(mem) & (1 << 64) - 1)
        m.memory.write(caller.HEAP_BASE + 8, 8, pack(mem) >> 64)
        m.memory.write(caller.HEAP_BASE + 16, 4, 0x99999999)
    nxt = m.step(row)
    flags = (m.cf, m.zf, m.sf, m.of, m.pf)
    return row.op, nxt, lanes(m.xmm[dst]), flags


def run_dist(code, dst=1, src=2, mem=None, mem_at=0):
    blob = code + b"\xc3" + bytes(16)
    ins = dist.decode_one(blob, 0, 0x1000)
    ret = dist.decode_one(blob, ins.size, 0x1000 + ins.size)
    m = dist.Machine(None, [ins, ret])
    m.xmm[dst] = [pack(A) & (1 << 64) - 1, pack(A) >> 64]
    if src != dst:
        m.xmm[src] = [pack(B) & (1 << 64) - 1, pack(B) >> 64]
    m.cf = m.zf = m.sf = m.of = m.pf = True
    if mem is not None:
        arena = m.arena(0x1000)
        m.regs[0] = arena.base + mem_at
        m.store(arena.base, 8, pack(mem) & (1 << 64) - 1)
        m.store(arena.base + 8, 8, pack(mem) >> 64)
        m.store(arena.base + 16, 4, 0x99999999)
    m.run(0x1000)
    flags = (m.cf, m.zf, m.sf, m.of, m.pf)
    return ins.op, 0x1000 + ins.size, lanes(m.xmm[dst][0] | m.xmm[dst][1] << 64), flags


RUNNERS = (run_caller, run_dist)


class Sha256MsgTests(unittest.TestCase):
    """SHA256MSG1/SHA256MSG2 (0F 38 CC/CD) in both fees evaluators.

    Both tools model the neighbouring packed-SSE forms (for example
    PUNPCKLDQ 66 0F 62) but the SHA-256 message-schedule pair fell
    through as undecodable/unlisted.  Each destination dword gains
    a small-sigma of a neighbouring dword: sigma0 for MSG1, sigma1
    for MSG2.  Expected lanes are the native SHA-NI results for
    A/B above.
    """

    def check(self, code, want_op, want, **kw):
        for run in RUNNERS:
            with self.subTest(run=run.__name__, code=code.hex()):
                op, nxt, got, flags = run(code, **kw)
                self.assertEqual(op, want_op)
                self.assertEqual(nxt, 0x1000 + len(code))
                self.assertEqual(got, want)
                self.assertEqual(flags, (True,) * 5)

    def test_msg1_register(self):
        self.check(bytes.fromhex("0f38ccca"), "sha256msg1", MSG1)

    def test_msg2_register(self):
        self.check(bytes.fromhex("0f38cdca"), "sha256msg2", MSG2)

    def test_msg1_memory(self):
        self.check(bytes.fromhex("0f38cc08"), "sha256msg1", MSG1, mem=B)

    def test_msg2_memory(self):
        self.check(bytes.fromhex("0f38cd08"), "sha256msg2", MSG2, mem=B)

    def test_msg1_misaligned_memory(self):
        # The m128 source need not be 16-byte aligned; reading at
        # +4 shifts the source dwords, so only the last lane moves.
        want = MSG1[:3] + (0x9DDDDDDD,)
        self.check(bytes.fromhex("0f38cc08"), "sha256msg1", want,
                   mem=B, mem_at=4)

    def test_destination_is_source(self):
        self.check(bytes.fromhex("0f38ccc9"), "sha256msg1",
                   MSG1[:3] + (0xA8888888,), src=1)
        self.check(bytes.fromhex("0f38cdc9"), "sha256msg2",
                   (0x11044444, 0xCCDDDDDD, 0xDDE1FEE6, 0x99AAACC6),
                   src=1)

    def test_rex_extended_registers(self):
        self.check(bytes.fromhex("450f38cdca"), "sha256msg2", MSG2,
                   dst=9, src=10)

    def test_mandatory_prefixes_refused(self):
        for prefix in (0x66, 0xF2, 0xF3):
            code = bytes([prefix]) + bytes.fromhex("0f38ccca")
            with self.subTest(prefix=hex(prefix)):
                with self.assertRaises(caller.EvidenceError):
                    caller.decode(lambda va, n, c=code: (c + bytes(16))[:n],
                                  0x1000)
                with self.assertRaises(dist.EvidenceError):
                    dist.decode_one(code + bytes(16), 0, 0x1000)

    def test_punpckldq_sibling_unchanged(self):
        want = (A[0], B[0], A[1], B[1])
        for run in RUNNERS:
            with self.subTest(run=run.__name__):
                op, nxt, got, _ = run(bytes.fromhex("660f62ca"))
                self.assertEqual((op, got), ("punpckldq", want))


if __name__ == "__main__":
    unittest.main()
