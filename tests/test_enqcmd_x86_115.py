import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class EnqcmdTests(unittest.TestCase):
    def test_enqueue_copies_64_bytes_and_clears_zf(self):
        # f2 0f 38 f8 03: enqcmd rax, [rbx]; f3 form is enqcmds.
        for prefix, name in ((0xF2, "enqcmd"), (0xF3, "enqcmds")):
            raw = [prefix, 0x0F, 0x38, 0xF8, 0x03]
            self.assertEqual(x86_115.decode(window(raw), 0).op, name)
            machine = x86_115.Machine(None)
            src = x86_115.HEAP_BASE
            dst = x86_115.HEAP_BASE + 0x1000
            machine.memory.put_bytes(src, bytes(range(64)))
            machine.regs[x86_115.RAX] = dst
            machine.regs[x86_115.RBX] = src
            machine.zf = True
            machine.step(x86_115.decode(window(raw), 0))
            self.assertEqual(machine.memory.bytes_at(dst, 64),
                             bytes(range(64)))
            self.assertFalse(machine.zf)

    def test_register_source_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0x38, 0xF8, 0xC3]), 0)


if __name__ == "__main__":
    unittest.main()
