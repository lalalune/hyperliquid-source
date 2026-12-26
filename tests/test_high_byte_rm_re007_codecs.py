"""Regression: legacy high-byte byte registers (AH/CH/DH/BH) must not be
decoded as SPL/BPL/SIL/DIL. Without a REX prefix, byte reg/r/m fields 4-7
name AH/CH/DH/BH (bits 15:8); with any REX prefix they name SPL/BPL/SIL/DIL.
These decoders refuse legacy high-byte registers in their other byte forms;
the forms below missed that refusal and silently executed against the low
byte of RSP/RBP/RSI/RDI instead.
"""
import importlib.util
import os
import sys
import types
from pathlib import Path

TOOLS = Path(os.environ.get("TOOLS_DIR", Path(__file__).resolve().parent.parent / "tools"))
for _n in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []


def load(name):
    if name == "bridge_state_serializer_115":
        # Its base decoder is the sibling tool in the same directory.
        load("bridge_event_name_codec_115")
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def decodes(mod, hexcode):
    code = bytes.fromhex(hexcode)
    img = types.SimpleNamespace(
        cache={}, read=lambda va, n, c=code: (c + b"\x90" * 32)[:n])
    try:
        mod.decode(img, 0)
        return True
    except Exception:
        return False


CASES = [('re006_tif_codec_115', ['88c4', '80c401', '80cc01', '80ec01', '80fc01', 'c6c401', '0fb6c4'], ['4088c4', '4080c401', '40c6c401', '400fb6c4', '88c0', '80c001', 'c6c001', '0fb6c0']), ('re007_borrow_lend_codec_115', ['88c4', '80c401', '80cc01', '80ec01', '80fc01', 'c6c401', '0fb6c4'], ['4088c4', '4080c401', '40c6c401', '400fb6c4', '88c0', '80c001', 'c6c001', '0fb6c0']), ('re007_margin_identifier_115', ['88c4', '80c401', '80cc01', '80ec01', '80fc01', 'c6c401', '0fb6c4'], ['4088c4', '4080c401', '40c6c401', '400fb6c4', '88c0', '80c001', 'c6c001', '0fb6c0']), ('re007_margin_mode_codec_115', ['88c4', '80c401', '80cc01', '80ec01', '80fc01', 'c6c401', '0fb6c4'], ['4088c4', '4080c401', '40c6c401', '400fb6c4', '88c0', '80c001', 'c6c001', '0fb6c0']), ('risk_outcome_kind_codec_115', ['88c4', '80c401', '80cc01', '80ec01', '80fc01', 'c6c401', '0fb6c4', 'c0e401'], ['4088c4', '4080c401', '40c6c401', '400fb6c4', '88c0', '80c001', 'c6c001', '0fb6c0', '40c0e401'])]


def test_legacy_high_byte_refused():
    for name, reject, accept in CASES:
        mod = load(name)
        for h in reject:
            assert not decodes(mod, h), (name, h, "AH form accepted")
        for h in accept:
            assert decodes(mod, h), (name, h, "valid form refused")


if __name__ == "__main__":
    test_legacy_high_byte_refused()
    print("ok")
