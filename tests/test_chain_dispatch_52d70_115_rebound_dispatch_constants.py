import importlib.util, os, pathlib, unittest
TOOL = "chain_dispatch_52d70_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_dispatch_constants(self):
        orig_rsi, orig_count = m.RSI_TARGET, m.DISPATCH_COUNT
        m.RSI_TARGET, m.DISPATCH_COUNT = 0x1111, 99
        try:
            owner = m.Owner(m.Node(0x1234))
            result = m.chain_dispatch(owner, [])
        finally:
            m.RSI_TARGET, m.DISPATCH_COUNT = orig_rsi, orig_count
        self.assertEqual(result[0], "dispatched")
        self.assertEqual(result[1], 0x1234)
        self.assertEqual(result[3][1], 0x5DD6060)
        self.assertEqual(result[3][3], 2)

    def test_well_formed_control(self):
        owner = m.Owner(m.Node(0x1234), counter=7)
        events = []
        result = m.chain_dispatch(owner, events)
        self.assertEqual(result[0], "dispatched")
        self.assertEqual(result[1], 0x1234)
        self.assertEqual(result[3][1], 0x5DD6060)
        self.assertEqual(result[3][3], 2)
        self.assertEqual(owner.counter, 8)
