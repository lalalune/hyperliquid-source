#!/usr/bin/env python3
"""LOCK prefix (F0) in the fees-credit-caller / evm-keccak #115 tools.

Both decoders consumed F0 and then ignored it, so e.g. ``f0 89 d8``
(lock mov eax, ebx), ``f0 01 d8`` (lock add eax, ebx), ``f0 90``
(lock nop) and ``f0 c3`` (lock ret) decoded and stepped as the
unprefixed instruction.  On real hardware LOCK is only defined on
the read-modify-write forms ADD/ADC/AND/BTC/BTR/BTS/CMPXCHG/
CMPXCHG8B/16B/DEC/INC/NEG/NOT/OR/SBB/SUB/XOR/XADD/XCHG with a
memory destination; every other use raises #UD.  The fix tracks the
prefix and refuses non-lockable forms at decode time, while the
lockable memory forms keep decoding and stepping as before.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('fees_credit_caller_115'),
           _load('evm_keccak_ripemd_115'))


def decode(module, hexs):
    code = bytes.fromhex(hexs)
    return module.decode(lambda va, n: code.ljust(n, b'\x90'), ENTRY)


class LockPrefixTest(unittest.TestCase):
    def test_lock_on_non_lockable_forms_is_refused(self):
        refused = (
            'f089d8',    # lock mov eax, ebx
            'f001d8',    # lock add eax, ebx (register destination)
            'f083c001',  # lock add eax, 1
            'f090',      # lock nop
            'f0c3',      # lock ret
            'f0833801',  # lock cmp dword [rax], 1 (cmp is not lockable)
            'f08500',    # lock test [rax], eax
            'f0f70001000000',  # lock test dword [rax], 1
            'f00fa300',  # lock bt [rax], eax (bt is not lockable)
            'f00fba2001',  # lock bt [rax], 1
            'f04889d8',  # lock + REX.W mov rax, rbx
            '66f089d8',  # 66 before lock mov ax, bx
            'f0f089d8',  # doubled lock mov eax, ebx
            'f00f1f00',  # lock nop dword [rax]
        )
        for module in MODULES:
            for hexs in refused:
                with self.subTest(module=module.__name__, code=hexs):
                    with self.assertRaises(module.EvidenceError):
                        decode(module, hexs)

    def test_lockable_memory_forms_still_decode(self):
        accepted = {
            'f00100': 'add',        # lock add [rax], eax
            'f0830001': 'add',      # lock add dword [rax], 1
            'f0480100': 'add',      # lock add [rax], rax
            'f0660100': 'add',      # lock add [rax], ax
            'f0ff00': 'inc',        # lock inc dword [rax]
            'f0ff08': 'dec',        # lock dec dword [rax]
            'f0f710': 'not',        # lock not dword [rax]
            'f0f718': 'neg',        # lock neg dword [rax]
            'f08700': 'xchg',       # lock xchg [rax], eax
            'f00fab00': None,       # lock bts [rax], eax
            'f00fba2801': None,     # lock bts [rax], 1
            'f00fb100': 'cmpxchg',  # lock cmpxchg [rax], eax
            'f00fc100': 'xadd',     # lock xadd [rax], eax
        }
        for module in MODULES:
            for hexs, op in accepted.items():
                with self.subTest(module=module.__name__, code=hexs):
                    insn = decode(module, hexs)
                    self.assertEqual(insn.a[0], 'm')
                    if op is not None:
                        self.assertEqual(insn.op, op)
                    self.assertEqual(insn.size, len(bytes.fromhex(hexs)))

    def test_unprefixed_forms_unchanged(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                self.assertEqual(decode(module, '89d8').op, 'mov')
                self.assertEqual(decode(module, '01d8').op, 'add')
                self.assertEqual(decode(module, '90').op, 'nop')
                self.assertEqual(decode(module, 'c3').op, 'ret')

    def test_lock_add_memory_steps(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                mach = module.Machine(object())
                addr = module.HEAP_BASE
                mach.regs[module.RAX] = addr
                mach.regs[module.RCX] = 7
                mach.memory.write(addr, 4, 0xFFFFFFF0)
                # lock add [rax], ecx
                mach.step(decode(module, 'f00108'))
                self.assertEqual(mach.memory.read(addr, 4), 0xFFFFFFF7)
                self.assertFalse(mach.cf)


if __name__ == '__main__':
    unittest.main()
