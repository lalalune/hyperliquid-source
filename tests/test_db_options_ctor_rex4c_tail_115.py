import pathlib
import struct
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import db_options_copy_ctor115  # noqa: E402
import db_options_default_ctor115  # noqa: E402
import db_options_options_ctor115  # noqa: E402

MODS = (db_options_copy_ctor115, db_options_default_ctor115, db_options_options_ctor115)
TVA = 0x5000000


class _FakeCs:
    def __init__(self, *args):
        self.detail = False

    def disasm(self, code, va):
        i = 0
        while i < len(code):
            op = code[i]
            n = 5 if op in (0xE8, 0xE9) else 7 if op in (0x48, 0x4C) else 1
            name = {0xE8: "call", 0xE9: "jmp", 0x90: "nop"}.get(op, "lea")
            arg = "0x%x" % (va + i + 5 + struct.unpack_from("<i", code, i + 1)[0]) if n == 5 else ""
            yield types.SimpleNamespace(address=va + i, size=n, mnemonic=name, op_str=arg)
            i += n


def _scan(mod, text):
    frames = "00 FDE cie=0 pc=%x..%x\n" % (TVA, TVA + len(text))
    fake_cap = types.SimpleNamespace(Cs=_FakeCs, CS_ARCH_X86=0, CS_MODE_64=0)
    with mock.patch.dict(sys.modules, {"capstone": fake_cap}):
        if hasattr(mod, "_tool_on_image"):
            with mock.patch.object(mod, "_tool_on_image", return_value=frames):
                return mod._caller_scan(text, {".text": (TVA, 0, len(text))})
        else:
            fake_sub = types.SimpleNamespace(check_output=lambda *a, **k: frames.encode())
            with mock.patch.object(mod, "_bin_path", return_value="unused"), mock.patch.object(mod, "subprocess", fake_sub):
                return mod._caller_scan(text, {".text": (TVA, 0, len(text))})


def _lea(mod, rex, modrm, at):
    return bytes([rex, 0x8D, modrm]) + struct.pack("<i", mod.CTOR_START - (TVA + at + 7))


def _call(mod, at):
    return b"\xe8" + struct.pack("<i", mod.CTOR_START - (TVA + at + 5))


class TestDbOptionsCtorCallerScan(unittest.TestCase):
    def test_rex_4c_lea_r8_r15_detected(self):
        nop = b"\x90"
        for mod in MODS:
            res = _scan(mod, nop * 4 + _lea(mod, 0x4C, 0x05, 4) + nop * 8)
            self.assertEqual(res["lea_refs"], [TVA + 4], mod.__name__)

    def test_end_of_text_lea_and_call_included(self):
        nop = b"\x90"
        for mod in MODS:
            res_lea = _scan(mod, nop * 4 + _lea(mod, 0x48, 0x3D, 4))
            self.assertEqual(res_lea["lea_refs"], [TVA + 4], mod.__name__)
            res_call = _scan(mod, nop * 4 + _call(mod, 4))
            self.assertEqual(res_call["sites"], [(TVA + 4, "call")], mod.__name__)

    def test_controls_unchanged(self):
        nop = b"\x90"
        for mod in MODS:
            self.assertEqual(_scan(mod, nop * 4 + _lea(mod, 0x48, 0x3D, 4) + nop * 8)["lea_refs"], [TVA + 4])
            self.assertEqual(_scan(mod, nop * 4 + _call(mod, 4) + nop * 8)["sites"], [(TVA + 4, "call")])
            self.assertEqual(_scan(mod, nop * 4 + b"\x4c\x8d\x05" + bytes(4) + nop * 8)["lea_refs"], [])


if __name__ == "__main__":
    unittest.main()
