"""legacy-inv-manual-argv-unknown: an extra argument must refuse, not write the inventory."""
import struct, subprocess, sys, tempfile, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/legacy/inv.py'
def _elf():
    data = bytearray(128)
    data[0:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<HH", data, 0x10, 2, 0x3E)
    struct.pack_into("<Q", data, 0x28, 64)
    struct.pack_into("<HHH", data, 0x3A, 64, 1, 0)
    return bytes(data)
class RegressionTests(unittest.TestCase):
    def test_extra_argv_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            binary = td / "bin"
            binary.write_bytes(_elf())
            out = td / "out.json"
            r = subprocess.run([sys.executable, str(TARGET), str(binary), str(out), "--check"],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(out.exists())
if __name__ == "__main__":
    unittest.main()
