import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import timeout_cache_regcell_paths_static as m


class TestStoreCensus(unittest.TestCase):
    def census(self, hexbytes):
        return m.store_census(bytes.fromhex(hexbytes), 0x1000)

    def test_rbp_r13_base_is_not_rip_relative(self):
        # rm=5 with mod=1/2 is [rbp/r13+disp]; only mod=0 is RIP-relative.
        self.assertEqual(
            self.census("894510"),  # mov [rbp+0x10],eax
            [{"site": "0x1000", "kind": "mov/xchg-store",
              "disp": "0x10", "base": "rbp"}])
        self.assertEqual(
            self.census("49894514"),  # mov [r13+0x14],rax
            [{"site": "0x1000", "kind": "mov/xchg-store",
              "disp": "0x14", "base": "r13"}])
        self.assertEqual(
            self.census("898510000000"),  # mov [rbp+0x10],eax (disp32)
            [{"site": "0x1000", "kind": "mov/xchg-store",
              "disp": "0x10", "base": "rbp"}])

    def test_other_memory_stores_to_the_cell_are_censused(self):
        cases = {
            "0f944310": "setcc-store",    # sete byte [rbx+0x10]
            "014310": "rmw-store",        # add [rbx+0x10],eax
            "f0014310": "rmw-store",      # lock add [rbx+0x10],eax
            "ff4310": "rmw-store",        # inc dword [rbx+0x10]
            "c6431001": "mov-imm-store",  # mov byte [rbx+0x10],1
            "864310": "mov/xchg-store",   # xchg [rbx+0x10],al
            "0f294310": "sse-store",      # movaps [rbx+0x10],xmm0
            "f30f114310": "sse-store",    # movss [rbx+0x10],xmm0
            "894310": "mov/xchg-store",   # mov [rbx+0x10],eax (control)
        }
        for hexbytes, kind in cases.items():
            with self.subTest(hexbytes=hexbytes):
                self.assertEqual(
                    self.census(hexbytes),
                    [{"site": "0x1000", "kind": kind,
                      "disp": "0x10", "base": "rbx"}])

    def test_read_only_forms_are_not_stores(self):
        self.assertEqual(self.census("8b4310"), [])   # mov eax,[rbx+0x10]
        self.assertEqual(self.census("f6431001"), [])  # test byte [rbx+0x10],1
        self.assertEqual(self.census("0fa34310"), [])  # bt [rbx+0x10],eax


if __name__ == "__main__":
    unittest.main()
