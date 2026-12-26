"""Regression test (RE-001-pair-insertion-sort-497e0-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-pair-insertion-sort-497e0-115/verify.py').read_text()
tree = ast.parse(SOURCE)
want = ['EXPECTED_FRAME_ROWS', 'EXPECTED_RELOCATION_ROWS', 'retained_mismatch']
nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.Assign))
         and (getattr(n, 'name', None) in want
              or any(getattr(t, 'id', '') in want
                     for t in getattr(n, 'targets', [])))]
ns = {}
exec(compile(ast.Module(body=nodes, type_ignores=[]), 'verify.py', 'exec'), ns)
missing = [name for name in want if name not in ns]
if missing:
    raise AssertionError(f"verify.py lacks exactness helper: {missing}")
EXPECTED_FRAME_ROWS = ns['EXPECTED_FRAME_ROWS']
EXPECTED_RELOCATION_ROWS = ns['EXPECTED_RELOCATION_ROWS']
retained_mismatch = ns['retained_mismatch']

class Exactness(unittest.TestCase):
    def test_retained_read(self):
        frames = "\n".join(['003488a4 0000000000000028 003488a8 FDE cie=00000000 pc=0000000005d497e0..0000000005d498b5', '007329f4 000000000000003c 000027c8 FDE cie=00730230 pc=0000000005d50470..0000000005d506a8', '007335f0 0000000000000040 000033c4 FDE cie=00730230 pc=0000000005d60090..0000000005d60388', '00734ca4 0000000000000048 00004a78 FDE cie=00730230 pc=0000000005d78b40..0000000005d7a806']) + "\n"
        relocs = "\n".join(['No R_X86_64_RELATIVE slot and no stored qword for 0x5d497e0: the', 'routine is reached only by code (6 direct calls, 0 tail jumps),', 'never by data. Checked with readelf -rW (no line names 5d497e0)', 'and a raw scan of work/hl-node-115.bin for the little-endian', 'qword 0x5d497e0 (absent). See verify.py checks 6 and 7.']) + "\n"
        self.assertIsNone(retained_mismatch(frames, relocs))
        self.assertEqual(retained_mismatch(frames.replace("5d498b5", "5d49800"), relocs),
                         "frames.txt")
        self.assertEqual(retained_mismatch(frames, "a relocation exists\n"),
                         "relocations.txt")

if __name__ == '__main__':
    unittest.main()
