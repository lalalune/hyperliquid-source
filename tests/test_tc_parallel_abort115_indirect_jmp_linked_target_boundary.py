import importlib.util, pathlib, sys, types, unittest
TOOL = "tc_parallel_abort115"
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_cap = types.ModuleType("capstone")
class _Cs:
    def __init__(self, *a): self.detail = False
    def disasm(self, data, addr): return []
_cap.Cs = _Cs; _cap.CS_ARCH_X86 = 3; _cap.CS_MODE_64 = 8
_cap.CS_GRP_CALL = 1; _cap.CS_GRP_JUMP = 2
_x86 = types.ModuleType("capstone.x86_const")
_x86.X86_OP_IMM = 2; _x86.X86_OP_MEM = 3; _x86.X86_REG_RIP = 41
_cap.x86_const = _x86
sys.modules["capstone"] = _cap; sys.modules["capstone.x86_const"] = _x86
_ei = types.ModuleType("elf_index"); _ei.sections = lambda data: []
sys.modules["elf_index"] = _ei
_fe = types.ModuleType("fde_extents"); _fe.eh_frame_records = lambda data, secs: ([], [])
sys.modules["fde_extents"] = _fe
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

DESCRIPTORS = (0x64bcbd8, 0x64bcbf0, 0x64bcb00)
class FakeElf:
    relas = []; cies = []; fdes = []
    def fde(self, va): return dict(start=va, end=va + 16, lsda=None)
    def relas_at(self, start, size):
        if start == 0x64b7070:
            return [dict(address=start, kind=8, addend=0x6000)]
        if start in DESCRIPTORS:
            return [dict(address=start, kind=8, addend=0x6100)]
        return []
    def read(self, va, size):
        if va in {d + 8 for d in DESCRIPTORS}:
            return (1).to_bytes(8, "little")[:size]
        return bytes(size)
    def section(self, va, size=1):
        return dict(address=0, size=0x100000, name="x", type=1, flags=4, offset=0)

def boundary_addresses(edges):
    m.Elf = lambda data: FakeElf()
    m.body = lambda elf, fde: dict(start=0x1000, end=0x2000, lsda=None, edges=edges)
    m.incoming = lambda elf, targets: dict(callers=[], rejected_raw_candidates=[])
    m.anchor_facts = lambda elf: {}
    return {b["address"] for b in m.capture(b"x")["outgoing_boundaries"]}

class T(unittest.TestCase):
    def test_defect(self):
        # Indirect tail-call jmp through a relocated slot: body() records
        # linked_target and no target, so the destination must still be
        # bound as an outgoing boundary, exactly like the indirect call.
        edges = [dict(kind="jmp", site=0x1100, slot=0x9000, linked_target=0x4000),
                 dict(kind="call", site=0x1110, slot=0x9010, linked_target=0x5000),
                 dict(kind="jmp", site=0x1120, target=0x1500)]
        self.assertEqual(boundary_addresses(edges), {0x4000, 0x5000, 0x6000})
    def test_control(self):
        # Direct external jmp and indirect call are boundaries in both
        # versions; a direct internal jmp stays excluded.
        edges = [dict(kind="jmp", site=0x1100, target=0x4000),
                 dict(kind="call", site=0x1110, slot=0x9010, linked_target=0x5000),
                 dict(kind="jmp", site=0x1120, target=0x1500)]
        self.assertEqual(boundary_addresses(edges), {0x4000, 0x5000, 0x6000})
if __name__ == "__main__":
    unittest.main()
