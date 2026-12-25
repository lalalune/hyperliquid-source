"""decode(): 66-prefixed imm16 forms and legacy high-byte byte registers."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_spot_mark_codec_115 as codec  # noqa: E402

class _Img:
    def __init__(self, code):
        self.code = code
    def read(self, va, n):
        return (self.code + b"\x90" * 32)[:n]

def _dec(hexbytes):
    return codec.decode(_Img(bytes.fromhex(hexbytes)), 0x1000)

def test_opsize16_imm16_length_and_value():
    # 66 81 C0 34 12 = add ax, 0x1234 (imm16, 5 bytes; was imm32/len 7)
    ins = _dec("6681c03412c3")
    assert (ins.op, ins.length, ins.imm, ins.size) == ("add", 5, 0x1234, 2)
    # 66 B8 34 12 = mov ax, 0x1234 ; 66 C7 C0 34 12 = mov ax, 0x1234
    assert (_dec("66b83412c3").length, _dec("66b83412c3").imm) == (4, 0x1234)
    assert (_dec("66c7c03412c3").length, _dec("66c7c03412c3").imm) == (5, 0x1234)
    # REX.W wins over 66: imm32 sign-extended
    ins = _dec("664881c034120000c3")
    assert (ins.length, ins.imm) == (8, 0x1234)
    ins = _dec("6648c7c0ffffffffc3")
    assert (ins.length, ins.imm) == (8, (1 << 64) - 1)

def test_legacy_high_byte_registers_rejected():
    # Without REX, byte-reg fields 4..7 are AH/CH/DH/BH, not SPL/BPL/SIL/DIL.
    for hx in ("88e0c3", "88c4c3", "0fb6c4c3", "c6c401c3"):
        try:
            _dec(hx)
        except codec.Reject:
            continue
        raise AssertionError(hx + " modelled a high-byte register as a low byte")

def test_well_formed_unchanged():
    ins = _dec("81c034120000c3")
    assert (ins.length, ins.imm) == (6, 0x1234)
    assert _dec("4088e0c3").reg == 4  # with REX: mov al, spl
    ins = _dec("6683c0ffc3")
    assert (ins.length, ins.imm) == (4, -1)
