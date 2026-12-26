import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for name, attrs in {
    "artifacts": {"ROOT": ROOT, "check": lambda *a: None, "manifest_item": lambda *a: None},
    "elf_index": {"sections": lambda *a: None, "unwind_index": lambda *a: None},
    "fde_extents": {"fde_extents": lambda *a: None},
    "freeze_snapshot_115": {"read_va": lambda *a: b"", "relative_relocations": lambda *a: {}},
}.items():
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules.setdefault(name, mod)
import locus_msgpack_fields_115 as msgpack
import locus_msc_fields_115 as msc
import lu_unfold_channel_115 as channel

class TruncatedPins(unittest.TestCase):
    def test_msgpack_dup_tail_stores_length_3(self):
        # mov [rsp+0x2f0],rax ; mov qword [rsp+0x2f8],3  (imm32 03 00 00 00)
        self.assertEqual(msgpack.DUP_TAIL, "48898424f002000048c78424f802000003000000")
    def test_msc_default_movsd_disp32(self):
        # movsd xmm0,[rip+0x4960a5] is 8 bytes; last disp32 byte must be pinned
        self.assertEqual(msc.FIXED[0x2fc2feb], "f20f1005a56049fd")
    def test_channel_select_bound_2(self):
        # mov dword [rsp+4],2 is 8 bytes; last imm32 byte must be pinned
        self.assertEqual(channel.FIXED[0x2ce0e53], "c744240402000000")
if __name__ == "__main__":
    unittest.main()
