import importlib.util, os, pathlib, unittest
TOOL = "packed_word_step115_rust"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, tempfile, types
_fde = types.ModuleType("fde_extents"); _fde.eh_frame_records = lambda data: (None, [])
_eng = types.ModuleType("evm_amount_scale")
class _Machine:
    def __init__(self, rows, memory, extra): self.rows = rows
class _Unmodelled(Exception): pass
class _Image:
    def __init__(self, data):
        self.sec = {".text.node115_permit_step_probe": (0, 64, 4)} if data[20] == 1 else {}
_eng.Machine = _Machine; _eng.Unmodelled = _Unmodelled; _eng.Image = _Image
_eng.REGS = {}; _eng.MASK = (1 << 64) - 1; _eng.RAX = 0; _eng.RSP = 4; _eng.RDI = 7
_eng.STACK_TOP = 0x8000; _eng.BUFFER = 0x4000; _eng.RET_MAGIC = 0xdead
_nat = types.ModuleType("ip_permit_state_static")
_nat.SHA = "0" * 64; _nat.analyze = lambda data: {}; _nat.read = lambda d, a, n: (0, b"")
_nat.attempt_projection = lambda p, w: ("empty-gate", w); _nat.guard_passes = lambda p, c: True
_nat.parameters = lambda data: {}
_cap = types.ModuleType("capstone")
_cap.CS_ARCH_X86 = 3; _cap.CS_MODE_64 = 3; _cap.CS_OP_REG = 1; _cap.CS_OP_IMM = 2; _cap.CS_OP_MEM = 3
class _Cs:
    def __init__(self, arch, mode): self.detail = False
    def disasm(self, body, addr):
        return [types.SimpleNamespace(size=len(body), operands=[], mnemonic="ret",
                                      address=addr, bytes=body, op_str="")]
_cap.Cs = _Cs
sys.modules.update({"fde_extents": _fde, "evm_amount_scale": _eng,
                    "ip_permit_state_static": _nat, "capstone": _cap})
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _elf(valid):
    data = bytearray(68)
    data[:6] = b"\x7fELF\x02\x01"
    data[16:20] = b"\x01\x00\x3e\x00"
    data[20] = 1 if valid else 0
    data[64:68] = b"\xc3\x00\x00\x00"
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(bytes(data)); f.close()
    return pathlib.Path(f.name)

class T(unittest.TestCase):
    def test_defect_missing_probe_section_refused(self):
        with self.assertRaises(ValueError):
            m.own_machine(_elf(False), "step")
    def test_control_valid_probe_section(self):
        machine, body = m.own_machine(_elf(True), "step")
        self.assertEqual(body, b"\xc3\x00\x00\x00")
        self.assertEqual(len(machine.rows), 1)
