"""Native widths of the compress-context gate flag and emit status.

Packet research/work-items/RE-001-zstd-compress-cache-115/:

setparam-6212010.objdump.txt, the +0xe18 flag is a dword and the
+0x388 guard a qword:
    6212014: mov 0xe18(%rdi),%eax
    621201a: test %eax,%eax
    6212074: cmpq $0x0,0x388(%rdi)

refresh-5f041d0.objdump.txt, only the status code byte is tested, and
that byte is what the caller gets back as the code:
    5f04299: movzbl (%rsp),%edx
    5f0429d: test %dl,%dl
    5f0433c: movzbl %dl,%eax
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from zstd_compress_cache_115 import (  # noqa: E402
    ERR_PARAM_OUT_OF_BOUND,
    ERR_PARAM_UNSUPPORTED,
    add_compression_type_record,
    create_cctx,
    set_parameter,
)


def _ctx(flag=0, guard=0):
    return {0xE18: flag, 0x388: guard, "params": {}}


def _refresh(status):
    owner = {"kind": 7, "flag44": 1, "flag18": 1}
    result = add_compression_type_record(
        owner, lambda record_type, payload: status,
        lambda: create_cctx(7, 0x108), set_parameter)
    return result, owner


class GateFlagWidth(unittest.TestCase):
    def test_flag_high_dword_is_not_read(self):
        # Low dword zero takes the unflagged table: 201 is accepted
        # and the +0x4 dirty dword is not written.
        ctx = _ctx(flag=1 << 32)
        self.assertEqual(set_parameter(ctx, 201, 1), 1)
        self.assertNotIn(0x04, ctx)
        self.assertEqual(ctx["params"], {0x24: 1})

    def test_flag_any_low_dword_bit_is_read(self):
        for flag in (1, 0x100, 0x80000000, -1):
            with self.subTest(flag=flag):
                self.assertEqual(set_parameter(_ctx(flag=flag), 201, 1),
                                 ERR_PARAM_UNSUPPORTED)

    def test_guard_is_a_full_qword(self):
        for guard in (1, 1 << 32, 1 << 63):
            with self.subTest(guard=guard):
                self.assertEqual(set_parameter(_ctx(guard=guard), 400, 1),
                                 ERR_PARAM_OUT_OF_BOUND)
                # 0x6212070: value 0 skips the guard.
                self.assertEqual(set_parameter(_ctx(guard=guard), 400, 0), 0)


class EmitStatusWidth(unittest.TestCase):
    def test_zero_code_byte_is_success(self):
        for status in (0, 0x100, 0x10000):
            with self.subTest(status=status):
                result, owner = _refresh(status)
                self.assertEqual(result, 0)
                self.assertEqual(owner["kind"], 7)
                self.assertEqual(owner["holder"]["kind_byte"], 7)
                self.assertEqual(owner["array"], {"size": 0x7FF5})

    def test_nonzero_code_byte_is_returned_alone(self):
        for status, code in ((5, 5), (0x105, 5), (0xFF, 0xFF)):
            with self.subTest(status=status):
                result, owner = _refresh(status)
                self.assertEqual(result, code)
                self.assertEqual(owner["kind"], 0)
                self.assertNotIn("holder", owner)
                self.assertNotIn("array", owner)


if __name__ == "__main__":
    unittest.main()
