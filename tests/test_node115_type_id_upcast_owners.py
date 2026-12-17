import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-type-id-upcast-owners/owners.py"


class TypeIdUpcastOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("type_id_upcast_owners", PACKET)
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)

    def test_records_and_shard_follow_from_the_node(self):
        self.packet.verify()

    def test_other_body_shapes_are_rejected(self):
        node = self.packet.Node()
        self.assertIsNotNone(node.field(0x5ca55e0, self.packet.TYPE_ID))
        self.assertIsNone(node.field(0x5ca55e0, self.packet.UPCAST))
        self.assertIsNone(node.field(0x5ca55e1, self.packet.TYPE_ID))

    def test_wrong_type_size_is_rejected(self):
        node, known = self.packet.Node(), self.packet.known_types()
        ident = next(k for k, v in known.items() if v[0] == "std::net::IpAddr")
        start = 0x25ebd50
        self.packet.classify(node, start, known)
        known[ident] = (known[ident][0], 16, known[ident][2])
        with self.assertRaises(AssertionError):
            self.packet.classify(node, start, known)


if __name__ == "__main__":
    unittest.main()
