#!/usr/bin/env python3
"""PUSH RSP stores the value RSP had before the push decremented it."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import re007_json_identifier_reader_115 as mod  # noqa: E402

VA = 0x1000


class CodeImage(mod.PatchedImage):
    def __init__(self, code):                                           # raw code bytes, no ELF container
        self.bytes, self.patches = code + bytes(32), {}
        self.cache, self.icache = {}, {}

    def read(self, va, n):
        if type(va) is not int or type(n) is not int or va < VA or n < 0 or va - VA + n > len(self.bytes):
            raise ValueError(f"read outside image: va={va!r} n={n!r}")
        return self.bytes[va - VA:va - VA + n]


def run(code_hex, **regs):
    machine = mod.Machine(CodeImage(bytes.fromhex(code_hex)), {})
    for name, value in regs.items():
        machine.regs[{'rax': 0, 'rbx': 3, 'r12': 12}[name]] = value
    machine.run(VA)
    return machine


ENTRY_RSP = mod.STACK_TOP - 8


class PushRsp(unittest.TestCase):
    def test_push_rsp_stores_the_old_value(self):
        self.assertEqual(run('5458c3').regs[0], ENTRY_RSP)              # push rsp; pop rax; ret

    def test_push_rsp_matches_a_prior_copy(self):
        machine = run('4889e35458c3')                                   # mov rbx, rsp; push rsp; pop rax
        self.assertEqual(machine.regs[0], machine.regs[3])

    def test_push_other_registers_unchanged(self):
        self.assertEqual(run('5358c3', rbx=0x1234).regs[0], 0x1234)
        self.assertEqual(run('415458c3', r12=0x5678).regs[0], 0x5678)

    def test_push_moves_rsp_by_eight(self):
        self.assertEqual(run('534889e05bc3').regs[0], ENTRY_RSP - 8)    # push rbx; mov rax, rsp; pop rbx

if __name__ == '__main__':
    unittest.main()
