import importlib.util, os, pathlib, unittest
TOOL = "list_scaled_pair_sum_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        header = m.ListHeader(); a = m.ListNode(1); b = m.ListNode(2, a)
        a.next_node = b; header.first = a
        def callee(payload, arg1, arg2):
            if payload == 2:
                a.next_node = header
            return (payload, 0)
        self.assertEqual(m.list_scaled_pair_sum(header, callee, None, None), (4, 0))
    def test_control(self):
        header = m.ListHeader(); a = m.ListNode(1); b = m.ListNode(2, header)
        a.next_node = b; header.first = a
        self.assertEqual(
            m.list_scaled_pair_sum(header, lambda p, x, y: (p, p), None, None),
            (3, 3))

if __name__ == "__main__":
    unittest.main()
