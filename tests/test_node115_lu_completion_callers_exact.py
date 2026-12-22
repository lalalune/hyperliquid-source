"""Exact-shape controls for check_fde() in tools/node115_lu_completion_callers.py.

Importing the verifier is avoided: the test extracts check_fde() via
AST and binds it to scratch packet files.
"""
import ast
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_check_fde(instrs):
    source = (ROOT / 'tools' / 'node115_lu_completion_callers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'check_fde':
            def fail(msg):
                raise AssertionError(msg)
            namespace = {'os': os, 'hashlib': hashlib, 'fail': fail,
                         'parse_objdump': lambda path: instrs}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         'node115_lu_completion_callers.py', 'exec'), namespace)
            return namespace['check_fde']
    raise AssertionError('check_fde() not found')


class CheckFdeExactTests(unittest.TestCase):
    def test_check_fde_exact_int_start_end(self):
        blob = bytes(range(256)) * 64
        raw = blob[0x10:0x30]
        instrs = [(0x1010, 'push', ''), (0x1020, 'ret', '')]
        check_fde = load_check_fde(instrs)
        args = dict(sha=hashlib.sha256(raw).hexdigest(),
                    first16=raw[:16].hex(), last16=raw[-16:].hex(),
                    total=2, body_n=2, tail_n=0, first_ret=0x102F,
                    int3_n=0, key_sites=[(0x1010, 'push')], label='scratch')
        with tempfile.TemporaryDirectory() as packet:
            Path(packet, 'fde.hex').write_text(raw.hex())
            # Bool/float/str bounds were coerced by slicing and
            # below-base bounds wrapped to the file tail before the fix.
            for start, end in [(True, 0x1030), (float(0x1010), 0x1030),
                               ('0x1010', 0x1030), (0x1010, True),
                               (0x1010, float(0x1030)), (0x1010, None)]:
                with self.subTest(start=start, end=end):
                    with self.assertRaisesRegex(TypeError, 'exact int'):
                        check_fde(blob, packet, 'fde.hex', 'fde.txt',
                                  start, end, **args)
            with self.assertRaisesRegex(ValueError, 'below .text base'):
                check_fde(blob, packet, 'fde.hex', 'fde.txt', 0x500, 0x510, **args)
            with self.assertRaisesRegex(ValueError, 'must exceed'):
                check_fde(blob, packet, 'fde.hex', 'fde.txt', 0x1030, 0x1010, **args)
            with self.assertRaisesRegex(ValueError, 'past end'):
                check_fde(blob, packet, 'fde.hex', 'fde.txt',
                          0x1000 + len(blob) - 2, 0x1000 + len(blob) + 16, **args)
            self.assertEqual(
                check_fde(blob, packet, 'fde.hex', 'fde.txt', 0x1010, 0x1030, **args),
                instrs)


if __name__ == '__main__':
    unittest.main()
