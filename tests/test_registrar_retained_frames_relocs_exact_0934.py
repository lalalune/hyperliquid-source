"""Regression test (RE-001-registrar-map-115)."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'research/work-items/RE-001-registrar-map-115/verify.py').read_text()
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
        frames = "\n".join(['00359a28 0000000000000038 00359a2c FDE cie=00000000 pc=0000000005f204e0..0000000005f205c3', '0037ae18 000000000000003c 0037ae1c FDE cie=00000000 pc=000000000620b470..000000000620b57d', '0076f9ec 000000000000003c 0003f7c0 FDE cie=00730230 pc=00000000061f91b0..00000000061f9277', '0076fa4c 000000000000004c 0003f820 FDE cie=00730230 pc=00000000061f92b0..00000000061f93c5', '00771060 0000000000000038 00040e34 FDE cie=00730230 pc=000000000620a500..000000000620a5bd']) + "\n"
        relocs = "\n".join(['offset\ttype\taddend\tsymbol', '0x63f3bf8\tR_X86_64_RELATIVE\t620b470\t', '0x64efa20\tR_X86_64_RELATIVE\t64efa20\t', '0x64fe448\tR_X86_64_RELATIVE\t64efa20\t', '0x64ed5d8\tR_X86_64_GLOB_DAT\t0000000000000000\t_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev@GLIBCXX_3.4.21 + 0']) + "\n"
        self.assertIsNone(retained_mismatch(frames, relocs))
        self.assertEqual(retained_mismatch(frames.replace("620b57d", "620b000"), relocs),
                         "frames.txt")
        self.assertEqual(retained_mismatch(frames, relocs.replace("620b470", "620b000")),
                         "relocations.txt")

if __name__ == '__main__':
    unittest.main()
