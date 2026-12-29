import importlib.util, os, pathlib, unittest
TOOL = "sentinel_chain_dispatch_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_max_nodes_takes_matching_sentinel_slot(self):
        second = {"slot_id": 0x111, "handler": lambda node: "right",
                  "next": None}
        first = {"slot_id": 0x5D2EFC0,
                 "handler": lambda node: "wrong", "next": second}
        receiver = {"slot_id": 0, "handler": lambda node: "recv",
                    "next": first}
        orig_nodes, orig_mask = m.MAX_NODES, m.MASK64
        orig_sentinels = m.SENTINELS
        m.MAX_NODES = 1
        m.MASK64 = 0
        m.SENTINELS = {0x70: 0x999, 0x78: 0x5D2EF10, 0x98: 0x5D2F070}
        try:
            self.assertEqual(m.run_sentinel(receiver, 0x70), "right")
        finally:
            m.MAX_NODES, m.MASK64 = orig_nodes, orig_mask
            m.SENTINELS = orig_sentinels
    def test_well_formed_control(self):
        node = {"slot_id": 0x222, "handler": lambda n: "hit",
                "next": None}
        receiver = {"slot_id": 0, "handler": lambda n: "recv",
                    "next": node}
        self.assertEqual(m.run_sentinel(receiver, 0x78), "hit")
