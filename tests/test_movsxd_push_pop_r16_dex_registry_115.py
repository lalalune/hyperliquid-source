import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_container_writers_115  # noqa: E402
import dex_registry_entry_stages_115  # noqa: E402
import dex_registry_stage_writers_115  # noqa: E402
import dex_registry_sub_deployers_115  # noqa: E402

MODS = (
    dex_registry_container_writers_115,
    dex_registry_entry_stages_115,
    dex_registry_stage_writers_115,
    dex_registry_sub_deployers_115,
)


class _DummyImg:
    def __init__(self, code):
        self._code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - 0x1000
        return self._code[off:off + n]


def _run_code(mod, raw, regs=None):
    code = bytes(raw) + b"\xc3"
    m = mod.Machine(_DummyImg(code), None, {}, {}, set())
    if regs:
        for k, v in regs.items():
            m.regs[k] = v
    m.run(0x1000, limit=32)
    return m, mod.STACK_TOP - 8


class TestDexRegistryMovsxdPushPop(unittest.TestCase):
    def test_movsxd_without_rexw(self):
        for mod in MODS:
            # 63 c1 = movsxd eax, ecx (32-bit copy, zero-extends bits 63:32)
            m, _ = _run_code(mod, b"\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF80000001})
            self.assertEqual(m.regs[0], 0x0000000080000001, mod.__name__)
            # 66 63 c1 = movsxd ax, cx (16-bit copy, preserves bits 63:16)
            m2, _ = _run_code(mod, b"\x66\x63\xc1", {0: 0x1122334455667788, 1: 0xDEADBEEF00008001})
            self.assertEqual(m2.regs[0], 0x1122334455668001, mod.__name__)
            # 48 63 c1 = movsxd rax, ecx (64-bit sign-extend)
            m3, _ = _run_code(mod, b"\x48\x63\xc1", {0: 0, 1: 0x80000001})
            self.assertEqual(m3.regs[0], 0xFFFFFFFF80000001, mod.__name__)

    def test_push_pop_r16_and_rsp(self):
        for mod in MODS:
            m, _ = _run_code(mod, b"\x66\x50\x66\x59", {0: 0x112233445566BEEF, 1: 0xAAAAAAAAAAAAAAAA})
            self.assertEqual(m.regs[1], 0xAAAAAAAAAAAABEEF, mod.__name__)
            m2, sp0 = _run_code(mod, b"\x66\x50\x48\x89\xe2\x48\x83\xc4\x02", {0: 0x1234})
            self.assertEqual(sp0 - m2.regs[2], 2, mod.__name__)
            self.assertEqual(m2.load(m2.regs[2], 2), 0x1234, mod.__name__)
            # push rsp; pop rax -> pre-decrement rsp
            m3, sp0 = _run_code(mod, b"\x54\x58")
            self.assertEqual(m3.regs[0], sp0, mod.__name__)
            # push (rsp-0x10); pop rsp; mov rax, rsp; mov rsp, rbx
            m4, sp0 = _run_code(mod, b"\x48\x89\xe3\x48\x89\xe2\x48\x83\xea\x10\x52\x5c\x48\x89\xe0\x48\x89\xdc")
            self.assertEqual(m4.regs[0], sp0 - 0x10, mod.__name__)


if __name__ == "__main__":
    unittest.main()
