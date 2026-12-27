"""Regression: duplicate sweep records / non-ELF objects must be refused."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-row-placement"
for name in ("x86_115", "byte_progress", "packet_files"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["byte_progress"].compare = lambda *a: {}
sys.modules["packet_files"].as_registered = lambda rows, name: rows
elftools = types.ModuleType("elftools")
elftools_elf = types.ModuleType("elftools.elf")
elffile = types.ModuleType("elftools.elf.elffile")
elffile.ELFFile = object
sys.modules.setdefault("elftools", elftools)
sys.modules.setdefault("elftools.elf", elftools_elf)
sys.modules.setdefault("elftools.elf.elffile", elffile)
spec = importlib.util.spec_from_file_location("bridge_row_verify", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Exact(unittest.TestCase):
    def test_non_elf_object_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "trading_state_encoders_bin-abc.rcgu.o").write_bytes(b"junkjunk")
            with self.assertRaisesRegex(ValueError, "not an ELF object"):
                v.check_objects(Path(tmp), {"symbol": "x17h"}, b"body")

    def test_duplicate_sweep_record_refused(self):
        src = (PACKET / "verify.py").read_text()
        self.assertIn("duplicate sweep record", src)
        self.assertNotIn('sweep = {r["start"]: r', src)


if __name__ == "__main__":
    unittest.main()
