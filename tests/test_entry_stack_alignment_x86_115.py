import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


class _Image:
    def __init__(self, code):
        self.blob = bytes(code) + bytes(64)

    def offset(self, va):
        return va


def run(code, stack=()):
    return x86_115.Machine(_Image(code)).run(0, {}, stack=stack)


class EntryStackAlignmentTests(unittest.TestCase):
    def test_entry_rsp_is_eight_mod_sixteen_for_any_stack_arg_count(self):
        # mov rax, rsp; and rax, 15; ret
        code = [0x48, 0x89, 0xE0, 0x48, 0x83, 0xE0, 0x0F, 0xC3]
        for count in range(5):
            with self.subTest(stack_args=count):
                self.assertEqual(run(code, stack=tuple(range(count))), 8)

    def test_stack_arguments_stay_above_the_return_address(self):
        # mov rax, [rsp + 8]; ret  /  mov rax, [rsp + 16]; ret
        first = [0x48, 0x8B, 0x44, 0x24, 0x08, 0xC3]
        second = [0x48, 0x8B, 0x44, 0x24, 0x10, 0xC3]
        self.assertEqual(run(first, stack=(0xABCDEF,)), 0xABCDEF)
        self.assertEqual(run(first, stack=(0x1111, 0x2222, 0x3333)), 0x1111)
        self.assertEqual(run(second, stack=(0x1111, 0x2222, 0x3333)), 0x2222)


if __name__ == "__main__":
    unittest.main()
