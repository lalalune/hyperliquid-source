import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "token_decimal_scaling_115", "x86_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
MODULES = ['staking_membership_request115', 'staking_snapshot_members115', 'transport_peer_json_115', 'transport_registry_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115']
PUSHW = ['staking_membership_request115', 'staking_snapshot_members115', 'transport_peer_json_115', 'transport_registry_map_115', 'hl_storage_owned_home_path_115', 'node_runtime_clap_arg_display_115']
import importlib
MODS = [importlib.import_module(n) for n in MODULES]
def dec(m, code):
    data = code + b"\x90" * 16
    return m.decode(lambda a, n: data[:n], 0x1000)
class T(unittest.TestCase):
    def test_cmov_not_taken_keeps_upper(self):
        # CMOVNE eax, ebx with ZF=1 leaves RAX entirely unchanged,
        # including bits 63:32 (no 32-bit writeback happens).
        for m in MODS:
            mach = m.Machine(None)
            mach.regs[0] = 0xDEADBEEF00000001
            mach.regs[3] = 0x1234
            mach.zf = True
            mach.step(dec(m, b"\x0f\x45\xc3"))
            self.assertEqual(mach.regs[0], 0xDEADBEEF00000001, m.__name__)
            mach.zf = False
            mach.step(dec(m, b"\x0f\x45\xc3"))
            self.assertEqual(mach.regs[0], 0x1234, m.__name__)
    def test_pushw_imm8(self):
        # 66 6A FF is PUSHW -1: RSP moves 2 and a word 0xFFFF lands;
        # REX.W wins over 66 and pushes the sign-extended qword.
        for m in MODS:
            if m.__name__ not in PUSHW:
                continue
            mach = m.Machine(None)
            mach.regs[m.RSP] = m.STACK_TOP - 0x100
            mach.step(dec(m, b"\x66\x6a\xff"))
            self.assertEqual(mach.regs[m.RSP], m.STACK_TOP - 0x102, m.__name__)
            self.assertEqual(mach.memory.read(mach.regs[m.RSP], 2), 0xFFFF, m.__name__)
            mach = m.Machine(None)
            mach.regs[m.RSP] = m.STACK_TOP - 0x100
            mach.step(dec(m, b"\x66\x48\x6a\xff"))
            self.assertEqual(mach.regs[m.RSP], m.STACK_TOP - 0x108, m.__name__)
            self.assertEqual(mach.memory.read(mach.regs[m.RSP], 8),
                             0xFFFFFFFFFFFFFFFF, m.__name__)
if __name__ == "__main__":
    unittest.main()
