import importlib.util
import struct
import sys
import types
from pathlib import Path

for _stub in ("node115_prior_corpus", "fde_extents"):
    sys.modules.setdefault(_stub, types.ModuleType(_stub))
sys.modules["fde_extents"].eh_frame_records = lambda *a, **k: []

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "node115_lu_grant_callers.py"
_spec = importlib.util.spec_from_file_location("node115_lu_grant_callers", _TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def _census(text, base=0x10000):
    by_name = {".text": (base, 0, len(text), 1)}
    return mod.census(text, by_name)


def test_got_site_ending_at_text_end():
    base = 0x10000
    slot = mod.GRANT_SLOT
    disp = slot - (base + 6)
    text = b"\xff\x15" + struct.pack("<i", disp)
    result = _census(text, base)
    assert result[1] == 1 and result[2] == 1, result


def test_e8_site_ending_at_text_end():
    base = 0x10000
    target = mod.GRANT_FDE
    rel = target - (base + 5)
    text = b"\xe8" + struct.pack("<i", rel)
    result = _census(text, base)
    assert result[0] == 1, result
