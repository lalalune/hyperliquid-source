import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/hl_quantities_deploy_dispatch_115.py'
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_reset_strict':
            ns = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_reset_strict']
    raise AssertionError('_reset_strict helper not found')
class StrictHeapResetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def fresh(self): return (b"SSSS", b"HHHH")
    def test_no_bare_reset_slice_assign_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("self.heap[:used] = memoryview(self.fresh[1])[:used]", src)
        self.assertNotIn("self.stack[:] = self.fresh[0]", src)
        self.assertEqual(src.count("_reset_strict(self.stack, self.heap, self.fresh, used)"), 1)
    def test_in_range_reset_identical_to_original(self):
        for used in (0, 2, 4):
            stack, heap = bytearray(b"abcd"), bytearray(b"wxyz")
            want_stack, want_heap = bytearray(b"abcd"), bytearray(b"wxyz")
            want_stack[:] = self.fresh()[0]
            want_heap[:used] = memoryview(self.fresh()[1])[:used]
            self.check(stack, heap, self.fresh(), used)
            self.assertEqual((bytes(stack), bytes(heap)), (bytes(want_stack), bytes(want_heap)))
    def test_used_beyond_heap_refused_not_clamped(self):
        stack, heap = bytearray(b"abcd"), bytearray(b"wxyz")
        old = bytearray(b"wxyz"); old[:10] = memoryview(b"HHHH")[:10]
        self.assertEqual(bytes(old), b"HHHH")  # original silently clamps to full reset
        with self.assertRaises(ValueError):
            self.check(stack, heap, self.fresh(), 10)
        self.assertEqual((bytes(stack), bytes(heap)), (b"abcd", b"wxyz"))
    def test_negative_used_refused_not_clamped(self):
        stack, heap = bytearray(b"abcd"), bytearray(b"wxyz")
        with self.assertRaises(ValueError):
            self.check(stack, heap, self.fresh(), -1)
        self.assertEqual((bytes(stack), bytes(heap)), (b"abcd", b"wxyz"))
    def test_short_fresh_images_refused_unchanged(self):
        stack, heap = bytearray(b"abcd"), bytearray(b"wxyz")
        with self.assertRaises(ValueError):
            self.check(stack, heap, (b"SS", b"HHHH"), 2)
        with self.assertRaises(ValueError):
            self.check(stack, heap, (b"SSSS", b"HH"), 4)
        self.assertEqual((bytes(stack), bytes(heap)), (b"abcd", b"wxyz"))
if __name__ == "__main__": unittest.main()
