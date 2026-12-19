"""Replay the node #115 0x5647720 hardfork_hashes read counter comparison and its registry row."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-hardfork-read"
sys.path[:0] = [str(ROOT / "research/work-items/RE-012-node115-replay-counter-5647da0"), str(ROOT / "tools")]


class HardforkRead(unittest.TestCase):
    def test_stored_body_replays_against_node(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("0x5647720 1526 / 1656 raw, 40 bound, 1496 unmasked, LSDA 68 rejected 1656 flips", out)
        self.assertIn("registered node115-foundation-hardfork-read-5647720", out)

    def test_changed_constant_or_destination_is_rejected(self):
        import census
        record = json.loads((PACKET / "records.json").read_bytes())["record"]
        model = record["source"]["model"]
        census.CASES[0x5647720] = (1656, 0x5a34472, 68, [int(x, 16) for x in record["operands"]])
        code = census.readers.Image().read(0x5647720, 1656, ".text")
        self.assertTrue(census.qualified(code, 0x5647720, model))
        # The dispatcher call: redirect it to the sibling reader's dispatcher 0x4e45700.
        first = model["fields"][0]["offset"]
        wrong = bytearray(code)
        struct.pack_into("<i", wrong, first, 0x4e45700 - (0x5647720 + first + 4))
        self.assertFalse(census.qualified(bytes(wrong), 0x5647720, model))
        # The Option niche test before the payload drop (cmp rax, [rsp+0xc8]; jo).
        at = code.index(bytes.fromhex("483b8424c8000000"))
        wrong = bytearray(code)
        wrong[at + 4] ^= 0x10
        self.assertFalse(census.qualified(bytes(wrong), 0x5647720, model))


if __name__ == "__main__":
    unittest.main()
