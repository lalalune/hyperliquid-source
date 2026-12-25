"""One-operand mul/imul/div and lzcnt in the #115 emulator copies.

Each row was recorded by executing the instruction on an x86-64 CPU with
RBX as the source: op, width, RAX, RDX, RBX, then RAX, RDX, CF, ZF, OF
after it. Only flags the instruction defines are compared.
"""
import importlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

TOOLS = [importlib.import_module(name) for name in (
    "action_timed_router_115", "evm_blake2f_compress115",
    "node_runtime_clap_arg_display_115", "re007_oracle_dispatch_115",
    "order_price_shape_115", "re004_action_dispatch_115",
    "re19_json_number_tail_115", "re8_quorum_count115",
    "transport_hpack_decode_115", "transport_hpack_encode_115",
    "transport_lz4_compress_115")]

NATIVE = (
    ("mul", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xDEADBEEFCAFE02D9, 0x1111222233334444, 1, 1, 1),
    ("mul", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0xDEADBEEFCAFEF11A, 0x1111222233334444, 1, 1, 1),
    ("mul", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE00F3, 0x1111222233334444, 0, 1, 0),
    ("mul", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xDEADBEEFCAFE0FD9, 0x1111222233333FFA, 1, 1, 1),
    ("mul", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0xDEADBEEFCAFEFE1A, 0x11112222333380F1, 1, 1, 1),
    ("mul", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE80F3, 0x1111222233330000, 0, 1, 0),
    ("mul", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xD0450FD9, 0x6D2A2FB8, 1, 1, 1),
    ("mul", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0x6A02FE1A, 0xCAFE80F1, 1, 1, 1),
    ("mul", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xCAFE80F3, 0x0, 0, 1, 0),
    ("mul", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0x84F15E4AD0450FD9, 0xFD5BDEEEB25B35, 1, 0, 1),
    ("mul", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0x42A482206A02FE1A, 0xDEADBEEFCAFE80F1, 1, 0, 1),
    ("mul", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE80F3, 0x0, 0, 0, 0),
    ("imul1", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xDEADBEEFCAFEFFD9, 0x1111222233334444, 0, 1, 0),
    ("imul1", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0xDEADBEEFCAFE001A, 0x1111222233334444, 0, 1, 0),
    ("imul1", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFEFFF3, 0x1111222233334444, 0, 1, 0),
    ("imul1", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xDEADBEEFCAFE0FD9, 0x111122223333C0F7, 1, 1, 1),
    ("imul1", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0xDEADBEEFCAFEFE1A, 0x1111222233330000, 1, 1, 1),
    ("imul1", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE80F3, 0x111122223333FFFF, 0, 1, 0),
    ("imul1", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0xD0450FD9, 0x18802FC2, 1, 1, 1),
    ("imul1", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0x6A02FE1A, 0x0, 0, 1, 0),
    ("imul1", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xCAFE80F3, 0xFFFFFFFF, 0, 1, 0),
    ("imul1", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x123456789AB7F03, 0x84F15E4AD0450FD9, 0xFFDA16776506DC32, 1, 0, 1),
    ("imul1", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFFFFFFFFFE, 0x42A482206A02FE1A, 0x0, 0, 0, 0),
    ("imul1", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE80F3, 0xFFFFFFFFFFFFFFFF, 0, 0, 0),
    ("div", 1, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xF1F2F3F4F5F6F7F8, 0xDEADBEEFCAFE1B85, 0x1111222233334444, 0, 0, 0),
    ("div", 2, 0xDEADBEEFCAFE80F3, 0x1111222233330007, 0xF1F2F3F4F5F6F7F8, 0xDEADBEEFCAFE0007, 0x111122223333B92B, 0, 0, 0),
    ("div", 4, 0xDEADBEEFCAFE80F3, 0x1111222200000007, 0xF1F2F3F4F5F6F7F8, 0x8, 0x1B46C133, 0, 0, 0),
    ("div", 8, 0xDEADBEEFCAFE80F3, 0x7, 0xF1F2F3F4F5F6F7F8, 0x8, 0x4F161F481B46C133, 0, 0, 0),
    ("lzcnt", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x0, 0xDEADBEEFCAFE0010, 0x1111222233334444, 1, 0, 0),
    ("lzcnt", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0xDEADBEEFCAFE000F, 0x1111222233334444, 0, 0, 0),
    ("lzcnt", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFF0000FFFF, 0xDEADBEEFCAFE0000, 0x1111222233334444, 0, 1, 0),
    ("lzcnt", 2, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x8000000000000000, 0xDEADBEEFCAFE0010, 0x1111222233334444, 1, 0, 0),
    ("lzcnt", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x0, 0x20, 0x1111222233334444, 1, 0, 0),
    ("lzcnt", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0x1F, 0x1111222233334444, 0, 0, 0),
    ("lzcnt", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFF0000FFFF, 0x10, 0x1111222233334444, 0, 0, 0),
    ("lzcnt", 4, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x8000000000000000, 0x20, 0x1111222233334444, 1, 0, 0),
    ("lzcnt", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x0, 0x40, 0x1111222233334444, 1, 0, 0),
    ("lzcnt", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x1, 0x3F, 0x1111222233334444, 0, 0, 0),
    ("lzcnt", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0xFFFFFFFF0000FFFF, 0x0, 0x1111222233334444, 0, 1, 0),
    ("lzcnt", 8, 0xDEADBEEFCAFE80F3, 0x1111222233334444, 0x8000000000000000, 0x0, 0x1111222233334444, 0, 1, 0),
)


class _Image:
    def relative(self):
        return {}


class NativeOperandWidths(unittest.TestCase):
    def test_results_match_the_cpu(self):
        for tool in TOOLS:
            for op, width, rax, rdx, rbx, want_a, want_d, cf, zf, of in NATIVE:
                with self.subTest(tool=tool.__name__, op=op, width=width, rbx=rbx):
                    machine = tool.Machine(_Image())
                    machine.regs[tool.RAX] = rax
                    machine.regs[tool.RDX] = rdx
                    machine.regs[tool.RBX] = rbx
                    operands = [("r", tool.RBX)]
                    if op == "lzcnt":
                        operands.insert(0, ("r", tool.RAX))
                    machine.step(tool.Insn(0, 5, op, *operands, width=width))
                    self.assertEqual(machine.regs[tool.RAX], want_a)
                    self.assertEqual(machine.regs[tool.RDX], want_d)
                    if op != "div":
                        self.assertEqual(bool(machine.cf), bool(cf))
                    if op in ("mul", "imul1"):
                        self.assertEqual(bool(machine.of), bool(of))
                    if op == "lzcnt":
                        self.assertEqual(bool(machine.zf), bool(zf))

    def test_f3_prefix_selects_lzcnt(self):
        for tool in TOOLS:
            for raw, op in ((b"\xf3\x48\x0f\xbd\xc3", "lzcnt"),
                            (b"\x48\x0f\xbd\xc3", "bsr")):
                with self.subTest(tool=tool.__name__, op=op):
                    data = raw + bytes(16)
                    row = tool.decode(lambda va, n: data[va:va + n], 0)
                    self.assertEqual((row.op, row.width), (op, 8))


if __name__ == "__main__":
    unittest.main()
