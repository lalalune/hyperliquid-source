"""Regression test: fde_count offset follows the encoded eh_frame_ptr width.

Builds minimal ELF64 files whose .eh_frame_hdr uses a non-4-byte
eh_frame_ptr encoding (DW_EH_PE_pcrel|DW_EH_PE_sdata8) and the usual
pcrel|sdata4 encoding, then runs inv.py on each.
"""
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def make_elf(hdr: bytes) -> bytes:
    shstr = b"\0.eh_frame_hdr\0.shstrtab\0"
    eh_name = shstr.index(b".eh_frame_hdr")
    shstr_name = shstr.index(b".shstrtab")
    eh_off = 64
    shstr_off = eh_off + len(hdr)
    shoff = shstr_off + len(shstr)
    shoff += (-shoff) % 8
    ehdr = bytearray(64)
    ehdr[:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<HH", ehdr, 0x10, 3, 0x3E)
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, 3, 2)

    def sh(name, typ, off, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, 0, 0, 1, 0)

    data = bytes(ehdr) + hdr + shstr
    data += b"\0" * (shoff - len(data))
    data += sh(0, 0, 0, 0)
    data += sh(eh_name, 1, eh_off, len(hdr))
    data += sh(shstr_name, 3, shstr_off, len(shstr))
    return data


def run_inv(hdr: bytes) -> dict:
    inv = Path(__file__).with_name("inv.py")
    with tempfile.TemporaryDirectory() as td:
        binary, out = Path(td) / "bin", Path(td) / "out.json"
        binary.write_bytes(make_elf(hdr))
        subprocess.run([sys.executable, "-I", str(inv), str(binary), str(out)],
                       check=True, capture_output=True, text=True)
        return json.loads(out.read_text())


def test_sdata8_ptr_count():
    # version, ptr_enc=pcrel|sdata8, cnt_enc=udata4, tbl_enc=datarel|sdata4;
    # eh_frame_ptr = -0x1000 (8 bytes), then fde_count = 42.
    hdr = bytes([1, 0x1C, 0x03, 0x3B]) + struct.pack("<q", -0x1000) + struct.pack("<I", 42)
    assert run_inv(hdr)["fde_count_eh_frame_hdr"] == 42


def test_sdata4_ptr_count_unchanged():
    hdr = bytes([1, 0x1B, 0x03, 0x3B]) + struct.pack("<i", -0x100) + struct.pack("<I", 7)
    assert run_inv(hdr)["fde_count_eh_frame_hdr"] == 7


def test_udata8_count():
    hdr = bytes([1, 0x1B, 0x04, 0x3B]) + struct.pack("<i", -0x100) + struct.pack("<Q", 12345678901)
    assert run_inv(hdr)["fde_count_eh_frame_hdr"] == 12345678901


def test_truncated_uleb128_ptr_omits_count():
    # ptr_enc=uleb128 whose only byte has the continuation bit set, then EOF:
    # must omit fde_count instead of raising IndexError.
    hdr = bytes([1, 0x01, 0x03, 0x3B, 0x80])
    assert "fde_count_eh_frame_hdr" not in run_inv(hdr)


def test_truncated_fixed_width_count_omits_count():
    # sdata4 ptr present, but only 2 of the 4 udata4 count bytes follow.
    hdr = bytes([1, 0x1B, 0x03, 0x3B]) + struct.pack("<i", -0x100) + b"\x2a\x00"
    assert "fde_count_eh_frame_hdr" not in run_inv(hdr)


def test_short_header_omits_count_and_encodings():
    # A 1-3 byte .eh_frame_hdr blob has no full 4-byte header: omit both
    # fde_count and the encodings instead of raising IndexError.
    for hdr in (b"\x01", bytes([1, 0x1B]), bytes([1, 0x1B, 0x03])):
        report = run_inv(hdr)
        assert "fde_count_eh_frame_hdr" not in report
        assert "eh_frame_hdr_encodings" not in report


if __name__ == "__main__":
    test_sdata8_ptr_count()
    test_sdata4_ptr_count_unchanged()
    test_udata8_count()
    test_truncated_uleb128_ptr_omits_count()
    test_truncated_fixed_width_count_omits_count()
    test_short_header_omits_count_and_encodings()
    print("ok")
