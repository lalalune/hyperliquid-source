"""Fast negative controls for relocation validation without cross-compilation."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-node115-l1map-address-nonce")
spec = spec_from_file_location("vote_inlining", PACKET / "inlining.py")
v = module_from_spec(spec)
spec.loader.exec_module(v)


class VoteInlining(unittest.TestCase):
    def test_guard(self):
        # Synthetic ET_REL fixture with all four fields of the guard.
        value = "13drop_in_placeNt5inner4Vote"
        rel = {46: (4, value, -4), 93: (4, value, -4), 106: (4, "_Unwind_Resume", -4),
               112: (9, "9panicking16panic_in_cleanup", -4)}
        src = bytearray(116)
        for i in (45, 92, 105):
            src[i] = 0xe8
        src[110:112] = b"\xff\x15"
        dst = src.copy()
        for pos, target in [(46, v.VOTE), (93, v.VOTE), (106, 0x63f0a50), (112, 0x64df4c0)]:
            dst[pos:pos+4] = (target - v.GUARD - pos - 4).to_bytes(4, "little", signed=True)
        slots = {0x64df4c0: "0x1680cab"}

        def check():
            v.compare(v.GUARD, src, dst, rel, {"value": value}, slots)

        check()
        for i in range(116):
            dst[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                check()
            dst[i] ^= 1
        for bad in ((4, value + ".other", -4), (4, value, -8), (9, value, -4)):
            rel[46] = bad
            with self.assertRaises(ValueError):
                check()
        rel[46] = rel[93]
        slots[0x64df4c0] = hex(v.VOTE)
        with self.assertRaisesRegex(ValueError, "relative slot"):
            check()
        del rel[93]
        with self.assertRaisesRegex(ValueError, "relocation set"):
            check()
