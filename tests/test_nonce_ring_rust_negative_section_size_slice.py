import importlib.util, os, pathlib, unittest
TOOL = "nonce_ring_rust"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
from pathlib import Path as _P
_TEXT = [(0x1000, b'')]
_SECTIONS = [[{'type': 1, 'address': 0x1000, 'size': 16, 'offset': 0, 'name': '.text'}]]
_SEC = [(0, 64, -60)]
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
    return mod
_stub('artifacts', ROOT=_P('/tmp'), check=lambda *a, **k: None,
      manifest_item=lambda *a, **k: {'sha256': ''})
_stub('fde_extents', fde_extents=lambda *a, **k: (None, [], None))
_stub('freeze_snapshot_115', SHA256='x', direct_calls=lambda *a, **k: [],
      fixed=lambda *a, **k: None, read_va=lambda d, va, s: b'',
      relative_relocations=lambda d: {}, rip_target=lambda *a, **k: 0,
      text=lambda d: _TEXT[0], frame=lambda *a, **k: (0, 0))
_stub('elf_index', sections=lambda d: _SECTIONS[0])
_stub('node115_prior_corpus', parse_range=lambda v: (0, 1))
class _Img:
    def __init__(self, data):
        self.sec = {'.text.node115_nonce_ring_is_ordered': _SEC[0]}
    def section(self, name):
        return _SEC[0]
_stub('evm_amount_scale', Image=_Img, Machine=lambda rows, mem, x: ('machine', rows),
      Unmodelled=type('Unmodelled', (Exception,), {}), REGS={},
      RSP=0, RDI=1, RSI=2, RDX=3, RCX=4, RAX=5, STACK_TOP=0x9000,
      BUFFER=0x8000, RET_MAGIC=0x1234)
_stub('nonce_ordering_static')
class _Insn:
    address = 0x100000; mnemonic = 'ret'; operands = []; size = 4
class _Cs:
    def __init__(self, *a): self.detail = False
    def disasm(self, body, addr): return [_Insn()] if body else []
    def reg_name(self, r): return ''
_stub('capstone', Cs=_Cs, CS_ARCH_X86=0, CS_MODE_64=0, CS_OP_REG=1,
      CS_OP_IMM=2, CS_OP_MEM=3)
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)


import struct, tempfile
def _obj():
    data = bytearray(64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 16, 1)
    struct.pack_into('<H', data, 18, 62)
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(bytes(data)); f.close()
    return f.name
class T(unittest.TestCase):
    def test_defect(self):
        _SEC[0] = (0, 64, -60)
        with self.assertRaises(ValueError):
            m.own_machine(_obj())
    def test_control(self):
        _SEC[0] = (0, 60, 4)
        machine, body, insns = m.own_machine(_obj())
        self.assertEqual(body, b'\x00' * 4)

if __name__ == "__main__":
    unittest.main()
