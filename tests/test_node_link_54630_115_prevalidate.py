import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "node_link_54630_115.py")
    spec = importlib.util.spec_from_file_location("node_link_54630_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PrevalidateTest(unittest.TestCase):
    def _holder(self, m, calls, c98=True):
        def handler(out_pair, node, aux):
            calls.append("handler")
            out_pair[1] = 0x5000
            aux[0] = 0x6000
        chain = [m.Node(slot_id=i, slot_fn=handler)
                 for i in range(5)]
        for first, second in zip(chain, chain[1:]):
            first.next = second
        return m.Holder(
            chain_head=chain[0], global_slot=99,
            c98_nonzero=c98, slot480_value=1,
            slot480_global=1, slot480_fn=None,
            flag_17b2_zero=True, obj68_108=0x108,
            obj68_120=0x120, anchor_addr=0x7000,
            anchor_tail=m.Node())

    def test_malformed_inputs_refuse_before_handler(self):
        m = _load()
        for byte_arg, flag, c98 in (("x", 0, True),
                                    (1, "x", True),
                                    (1, 0, "false")):
            calls = []
            holder = self._holder(m, calls, c98=c98)
            with self.subTest(byte_arg=byte_arg, flag=flag,
                              c98=c98):
                with self.assertRaises(ValueError):
                    m.link_node(holder, byte_arg, flag)
                self.assertEqual(calls, [])
                self.assertEqual(holder.freed, [])
                self.assertEqual(holder.mutex_calls, [])
                self.assertIsNone(holder.anchor_tail.f20)

    def test_well_formed_control(self):
        m = _load()
        calls = []
        holder = self._holder(m, calls)
        node = m.link_node(holder, 7, 0)
        self.assertEqual(calls, ["handler"])
        self.assertEqual(node.f40, 7)
        self.assertIs(holder.anchor_tail.f20, node)
        self.assertEqual(holder.count, 1)


if __name__ == "__main__":
    unittest.main()
