"""Regression: non-ELF objects / missing functions must be refused."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-bridge-rows"
for name in ("unwind_compare_115", "unwind_registry"):
    sys.modules.setdefault(name, types.ModuleType(name))
for fn in ("compiled_frame", "frame_digest", "frame_sizes"):
    setattr(sys.modules["unwind_registry"], fn, lambda *a: None)
spec = importlib.util.spec_from_file_location("unwind_sweep_bridge", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
v.sections = lambda: iter(())


class Exact(unittest.TestCase):
    def test_non_elf_object_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "trading_state_encoders_bin-abc.rcgu.o").write_bytes(b"junk")
            with self.assertRaisesRegex(ValueError, "not an ELF object"):
                v.extract(Path(tmp))

    def test_missing_function_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "missing function"):
                v.extract(Path(tmp))


if __name__ == "__main__":
    unittest.main()
