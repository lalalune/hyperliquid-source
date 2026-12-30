"""abci-step-observer-writer-115-relocation-duplicate-slot: duplicate relocation slot must be rejected."""
import ast
import struct
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/abci_step_observer_writer_115.py'
def _extract(name, extra=None):
    src = TARGET.read_text(encoding='utf-8')
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    ns = {'struct': struct}
    ns.update(extra or {})
    exec(compile(ast.Module(body=[fn], type_ignores=[]), '<fn>', 'exec'), ns)
    return ns[name]
class DuplicateRelocationTests(unittest.TestCase):
    def _call(self, entries):
        data = b''.join(struct.pack('<QQq', slot, info, addend) for slot, info, addend in entries)
        sec = {'name': '.rela.dyn', 'type': 4, 'offset': 0, 'size': len(data)}
        fn = _extract('relocations', {'sections': lambda d: [sec], 'MASK': (1 << 64) - 1})
        return fn(data)
    def test_single_slot_ok(self):
        self._call([(0x1000, 8, 0x2000)])
    def test_duplicate_slot_rejected(self):
        with self.assertRaises(ValueError):
            self._call([(0x1000, 8, 0x2000), (0x1000, 8, 0x3000)])
    def test_duplicate_across_types_rejected(self):
        with self.assertRaises(ValueError):
            self._call([(0x1000, 8, 0x2000), (0x1000, 6, 0)])
if __name__ == '__main__':
    unittest.main()
