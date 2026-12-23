"""Exercise the real #115 FDE reader on a short, fully tiled exhibit."""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from node115_lu_completion_callers import check_fde  # noqa: E402


class CheckFdeExactTests(unittest.TestCase):
    def test_check_fde_exact_int_start_end(self):
        raw = b"\x55" + b"\x90" * 30 + b"\xc3"
        blob = bytes(0x10) + raw
        fields = ["push rbp"] + ["nop"] * 30 + ["ret"]
        instrs = [(va, field, f"{va:x}:\t{value:02x}\t{field}")
                  for va, (value, field) in enumerate(zip(raw, fields), 0x1010)]
        args = dict(sha=hashlib.sha256(raw).hexdigest(),
                    first16=raw[:16].hex(), last16=raw[-16:].hex(),
                    total=32, body_n=32, tail_n=0, first_ret=0x102F,
                    int3_n=0, key_sites=[(0x1010, 'push')], label='scratch')
        with tempfile.TemporaryDirectory() as packet:
            Path(packet, 'fde.hex').write_text(raw.hex() + "\n")
            Path(packet, 'fde.objdump.txt').write_text(
                "".join(line + "\n" for _, _, line in instrs))
            # Bool/float/str bounds were coerced by slicing and
            # below-base bounds wrapped to the file tail before the fix.
            for start, end in [(True, 0x1030), (float(0x1010), 0x1030),
                               ('0x1010', 0x1030), (0x1010, True),
                               (0x1010, float(0x1030)), (0x1010, None)]:
                with self.subTest(start=start, end=end):
                    with self.assertRaisesRegex(TypeError, 'exact int'):
                        check_fde(blob, packet, 'fde.hex', 'fde.objdump.txt',
                                  start, end, **args)
            with self.assertRaisesRegex(ValueError, 'below .text base'):
                check_fde(blob, packet, 'fde.hex', 'fde.objdump.txt', 0x500, 0x510, **args)
            with self.assertRaisesRegex(ValueError, 'must exceed'):
                check_fde(blob, packet, 'fde.hex', 'fde.objdump.txt', 0x1030, 0x1010, **args)
            with self.assertRaisesRegex(ValueError, 'past end'):
                check_fde(blob, packet, 'fde.hex', 'fde.objdump.txt',
                          0x1000 + len(blob) - 2, 0x1000 + len(blob) + 16, **args)
            self.assertEqual(
                check_fde(blob, packet, 'fde.hex', 'fde.objdump.txt', 0x1010, 0x1030, **args),
                instrs)


if __name__ == '__main__':
    unittest.main()
