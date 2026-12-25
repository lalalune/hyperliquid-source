"""PSRLD (66 0F D2) in the node #115 EVM CREATE and stack/memory evaluators."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_create_opcodes_115 as create  # noqa: E402
import evm_stack_memory_opcodes_115 as stack  # noqa: E402

VALUE = 0x80000001_00000002_00000003_00000004


class Image:
    def __init__(self, code):
        self._code = code
        self.relative = {}

    def code(self, va, size):
        return (self._code + b"\x90" * 16)[:size]

    def read(self, at, size):
        raise AssertionError(f"unexpected read at {at:#x}")

    def section_of(self, at):
        return (None, None)


def run(mod, code, xmm=None, regs=None, mem=None):
    machine = mod.Machine(Image(code))
    for index, value in (xmm or {}).items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    if mem is not None:
        at, data = mem
        machine.add_region(at, 0x100, data)
    machine.cf = machine.zf = True
    machine.sf = machine.pf = False
    nxt = machine.step(0x1000)
    assert (machine.cf, machine.zf, machine.sf, machine.pf) == (True, True, False, False)
    return machine, nxt


def shifted(value, count):
    return sum((0 if count > 31 else ((value >> (32 * i)) & 0xFFFFFFFF) >> count) << (32 * i)
               for i in range(4))


class PsrldTest(unittest.TestCase):
    def test_register_counts(self):
        for mod in (create, stack):
            for count in (0, 4, 31, 32, 1 << 63):
                machine, nxt = run(mod, bytes.fromhex("660fd2ca"), {1: VALUE, 2: count})
                self.assertEqual(machine.xmm[1], shifted(VALUE, count))
                self.assertEqual(nxt, 0x1004)

    def test_self_source_count_is_low64_of_destination(self):
        for mod in (create, stack):
            machine, _ = run(mod, bytes.fromhex("660fd2c9"), {1: (1 << 64) | 4})
            self.assertEqual(machine.xmm[1], shifted((1 << 64) | 4, 4))

    def test_memory_source_and_alignment(self):
        count = (9).to_bytes(16, "little")
        for mod in (create, stack):
            machine, _ = run(mod, bytes.fromhex("660fd208"), {1: VALUE}, {0: 0x2000_0000},
                             (0x2000_0000, count))
            self.assertEqual(machine.xmm[1], shifted(VALUE, 9))
            with self.assertRaises(Exception):
                run(mod, bytes.fromhex("660fd208"), {1: VALUE}, {0: 0x2000_0008},
                    (0x2000_0000, count))

    def test_rex_r_and_b(self):
        for mod in (create, stack):
            machine, nxt = run(mod, bytes.fromhex("66450fd2ca"), {9: VALUE, 10: 1})
            self.assertEqual(machine.xmm[9], shifted(VALUE, 1))
            self.assertEqual(nxt, 0x1005)

    def test_mandatory_prefix(self):
        for mod in (create, stack):
            for code in ("0fd2ca", "f2660fd2ca", "f3660fd2ca"):
                with self.assertRaises(Exception, msg=code):
                    run(mod, bytes.fromhex(code), {1: VALUE, 2: 4})


if __name__ == "__main__":
    unittest.main()
