import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target

class T(unittest.TestCase):
    """Segment-override prefixes (ES/CS/SS/DS/FS/GS = 26/2E/36/3E/64/65)
    are valid legacy prefixes in 64-bit mode (Intel SDM Vol. 2, instruction
    prefix order); FS/GS overrides are how TLS accesses are encoded. This
    decoder skipped only CS (2E), so an FS/GS-prefixed instruction fell
    through to opcode dispatch and was refused/misdecoded."""
    def dec(self, code):
        data = bytes(code) + b"\x90" * 16
        return target.decode(lambda va, n: data[:n], 0x1000)
    def test_segment_prefixed_mov_decodes(self):
        for seg in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
            ins = self.dec(bytes([seg]) + b"\x48\x8b\x04\x25\x00\x00\x00\x00")
            self.assertEqual(ins.op, "mov", hex(seg))
    def test_plain_mov_still_decodes(self):
        self.assertEqual(self.dec(b"\x48\x8b\x04\x25\x00\x00\x00\x00").op, "mov")

if __name__ == "__main__":
    unittest.main()
