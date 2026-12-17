import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-evm-json-pretty-22eab20-partial"
spec = importlib.util.spec_from_file_location("evm_json_pretty_22eab20", PACKET / "verify.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

END_TAIL = ["cmp byte ptr [rsp + 1], 0", "je L"]


class EvmJsonPretty22eab20Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.Image(packet.TARGET.read_bytes())
        cls.bodies = packet.committed()
        cls.facts = packet.facts(cls.image, cls.bodies)

    def test_native_partial(self):
        f = self.facts["native"]
        self.assertEqual(f["target"]["size"], 453)
        self.assertEqual(f["built_size"], 439)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["callers"], ["0x25aadef"])
        self.assertEqual(f["direct_calls"], {"target": 8, "built": 8})
        self.assertEqual(f["shape_diff_lines"], 6)
        self.assertEqual(f["target_only"], END_TAIL + ["mov rsi, qword ptr [r14]", "add r14, 8", "mov rdi, r14"])
        self.assertEqual(f["built_only"], ["mov rdi, rsp"])

    def test_erc20_partial(self):
        f = self.facts["erc20"]
        self.assertEqual(f["target"]["size"], 746)
        self.assertEqual(f["built_size"], 722)
        self.assertFalse(f["byte_match"])
        self.assertEqual(f["callers"], ["0x25a5d0f", "0x25a7a84", "0x25a7c23"])
        self.assertEqual(f["direct_calls"], {"target": 14, "built": 14})
        self.assertEqual(f["shape_diff_lines"], 9)
        self.assertEqual(f["target_only"][:3], ["xor eax, eax", "test byte ptr [rsp], 1", "jne L"])
        self.assertEqual(f["built_only"], ["mov rdi, rsp"])

    def test_end_object_is_the_target_end_call(self):
        self.assertEqual(self.facts["native"]["target_call_destinations"][4], "0x232b070")
        self.assertEqual(self.facts["erc20"]["target_call_destinations"][9], "0x232b070")

    def test_wrong_body_rejected(self):
        broken = dict(self.bodies)
        broken["native"] = self.bodies["native"][:-1]
        with self.assertRaises(ValueError):
            packet.facts(self.image, broken)

    def test_wrong_target_digest_rejected(self):
        with self.assertRaises(ValueError):
            packet.Image(packet.TARGET.read_bytes()[:4096])


if __name__ == "__main__":
    unittest.main()
