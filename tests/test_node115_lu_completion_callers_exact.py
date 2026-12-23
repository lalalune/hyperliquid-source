"""Exact-shape controls for check_fde() in tools/node115_lu_completion_callers.py.

The verifier runs its checks only under __main__, so the test imports it
and binds check_fde() to scratch packet files.
"""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check_fde():
    spec = importlib.util.spec_from_file_location(
        'node115_lu_completion_callers', ROOT / 'tools' / 'node115_lu_completion_callers.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check_fde


class CheckFdeExactTests(unittest.TestCase):
    def test_check_fde_exact_int_start_end(self):
        # push rbp, 30 nops, ret: one instruction a byte, listed as objdump -M intel does.
        raw = b'\x55' + b'\x90' * 30 + b'\xc3'
        blob = (bytes(range(256)) * 64)[:0x10] + raw + (bytes(range(256)) * 64)[0x30:]
        text = {0x55: 'push   rbp', 0x90: 'nop', 0xc3: 'ret'}
        lines = [f' {0x1010 + i:x}:\t{b:02x}                   \t{text[b]}' for i, b in enumerate(raw)]
        instrs = [(0x1010 + i, ' '.join(text[b].split()), lines[i].strip()) for i, b in enumerate(raw)]
        check_fde = load_check_fde()
        args = dict(sha=hashlib.sha256(raw).hexdigest(),
                    first16=raw[:16].hex(), last16=raw[-16:].hex(),
                    total=32, body_n=32, tail_n=0, first_ret=0x102F,
                    int3_n=0, key_sites=[(0x1010, 'push')], label='scratch')
        with tempfile.TemporaryDirectory() as folder:
            packet = str(Path(folder).resolve())  # the reader refuses a symlinked parent
            Path(packet, 'fde.hex').write_text(raw.hex() + '\n')
            Path(packet, 'fde.objdump.txt').write_text('\n'.join(lines) + '\n')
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
