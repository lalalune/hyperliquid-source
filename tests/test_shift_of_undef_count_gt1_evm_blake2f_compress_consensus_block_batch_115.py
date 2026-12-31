import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeImage:
    def relative(self):
        return {}


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def check(self, module, op):
        def run(count):
            machine = module.Machine(FakeImage())
            machine.regs[0] = 0x4000000000000000
            machine.of = True
            machine.step(module.Insn(0, 1, op, a=("r", 0), b=("i", count), width=8))
            return machine

        machine = run(2)
        self.assertIsNone(machine.of)
        for code in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(module.Halt):
                machine.condition(code)
        machine.condition(2)  # CF-reading condition does not read OF
        self.assertIsInstance(run(1).of, bool)
        self.assertIsInstance(run(65).of, bool)  # masked count 65 -> 1 defines OF
        self.assertIs(run(0).of, True)
        self.assertIs(run(64).of, True)  # masked count 64 -> 0 leaves flags untouched

    def test_first_tool(self):
        module = load("evm_blake2f_compress115", "evm_blake2f_compress115.py")
        self.check(module, "rol")
        self.check(module, "shl")

    def test_second_tool(self):
        module = load("consensus_block_batch_115", "consensus_block_batch_115.py")
        self.check(module, "rol")
        self.check(module, "shl")


if __name__ == "__main__":
    unittest.main()
