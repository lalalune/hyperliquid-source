"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the re010_tagged_content_visitor_115, re010_env79_variant_matchers_115, re010_action_msgpack_identifier_115, re010_action_msgpack_number_identifier_115
interpreters (#115). Their decode() rejected 98/99, so 66 98 / 98 /
48 98 / 66 99 / 99 / 48 99 raised Fault instead of sign-extending the
accumulator or sign-filling rdx."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.SimpleNamespace(sections=lambda data: [], eh_frame_records=None, uleb=None))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


MODULES = []
MODULES.append(_load("re010_tagged_content_visitor_115"))
MODULES.append(_load("re010_env79_variant_matchers_115"))
MODULES.append(_load("re010_action_msgpack_identifier_115"))
MODULES.append(_load("re010_action_msgpack_number_identifier_115"))
ENTRY = 0x400000


class _Image:
    def __init__(self, code):
        self._code = code + bytes(16)

    def read(self, va, n):
        return self._code[va - ENTRY:va - ENTRY + n]


def run(mod, code, rax=0, rdx=0):
    cls = getattr(mod, 'Machine', None) or mod.World
    machine = cls.__new__(cls)
    machine.r = [0] * 16
    machine.r[0] = rax
    machine.r[2] = rdx
    machine.flags = dict(z=1, c=0, s=1, o=0, p=1)
    ins = mod.decode(_Image(code), ENTRY)
    machine.step(ins, ENTRY + ins.size)
    assert machine.flags == dict(z=1, c=0, s=1, o=0, p=1)
    return machine.r[0], machine.r[2]


class CbwCwdTest(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        for mod in MODULES:
            self.assertEqual(run(mod, b"\x66\x98", rax=0x1122334455667780)[0], 0x112233445566FF80)
            self.assertEqual(run(mod, b"\x66\x98", rax=0x112233445566777F)[0], 0x112233445566007F)
            self.assertEqual(run(mod, b"\x98", rax=0x1122334455668000)[0], 0xFFFF8000)
            self.assertEqual(run(mod, b"\x98", rax=0x1122334455667FFF)[0], 0x00007FFF)
            self.assertEqual(run(mod, b"\x48\x98", rax=0x1122334480000000)[0], 0xFFFFFFFF80000000)
            self.assertEqual(run(mod, b"\x66\x48\x98", rax=0x112233447FFFFFFF)[0], 0x000000007FFFFFFF)

    def test_cwd_cdq_cqo(self):
        for mod in MODULES:
            self.assertEqual(run(mod, b"\x66\x99", rax=0x8000, rdx=0x1122334455667788),
                             (0x8000, 0x112233445566FFFF))
            self.assertEqual(run(mod, b"\x66\x99", rax=0x7FFF, rdx=0x1122334455667788),
                             (0x7FFF, 0x1122334455660000))
            self.assertEqual(run(mod, b"\x99", rax=0x80000000, rdx=0x1122334455667788)[1], 0xFFFFFFFF)
            self.assertEqual(run(mod, b"\x99", rax=0x7FFFFFFF, rdx=0x1122334455667788)[1], 0)
            self.assertEqual(run(mod, b"\x48\x99", rax=0x8000000000000000)[1], 0xFFFFFFFFFFFFFFFF)
            self.assertEqual(run(mod, b"\x66\x48\x99", rax=0x7FFFFFFFFFFFFFFF)[1], 0)


if __name__ == "__main__":
    unittest.main()
