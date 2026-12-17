#!/usr/bin/env python3
"""RE-005 node #115: emulated #115 machine-code differential vectors for serialization (bincode_fork).

Runs pinned node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after the SHA-256 check in x86_115):

  A. IntegerType::fmt (0x1609a40..0x1609a6c): all 13 discriminants 0..12 -> exact variant name.
  B. <DecodeError as Display>::fmt (0x1609a70) & <&DecodeError as Debug>::fmt (0x16087a0):
     all 18 DecodeError discriminants 0..17 -> exact variant name and field names in order.
  C. varint_decode_u32_slow (0x5822490) with real cold_invalid_int (0x5822700):
     <251, 251 (u16), 252 (u32), 253/254/255 (InvalidIntegerType), empty & truncated slices.
  D. varint_decode_u64_slow (0x58225c0) with real cold_invalid_int (0x5822700):
     <251, 251 (u16), 252 (u32), 253 (u64), 254/255 (InvalidIntegerType), empty & truncated slices.
  E. varint_decode_usize_slow (0x5822710) with real cold_invalid_int (0x5822700):
     <251, 251 (u16), 252 (u32), 253 (usize), 254/255 (InvalidIntegerType), empty & truncated slices.

    python3 research/work-items/RE-005-node115-serialization-behavior-emulation/emulate.py          # check
    python3 research/work-items/RE-005-node115-serialization-behavior-emulation/emulate.py --write  # regenerate
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"

VA_INT_FMT = 0x1609A40
VA_ERR_DISPLAY = 0x1609A70
VA_ERR_DEBUG = 0x16087A0
VA_FAST_U32 = 0x5821150
VA_FAST_U64 = 0x5821250
VA_FAST_USIZE = 0x5821340
VA_VARINT_U32 = 0x5822490
VA_VARINT_U64 = 0x58225C0
VA_COLD_INV_INT = 0x5822700
VA_VARINT_USIZE = 0x5822710

SLOT_FMT_WRITE = 0x64DF6F0
SLOT_DEBUG_FIELD = 0x64DFAD0
SLOT_DEBUG_FINISH = 0x64DF700
VA_DEBUG_TUPLE_FIELD = 0x1608340


def bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def run_integer_type_fmt(img: X.Image) -> list[tuple]:
    rows = []
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    for tag in range(13):
        captured = {}
        def hook_write_str(m: X.Machine):
            ptr = m.regs[X.RSI]
            ln = m.regs[X.RDX]
            captured["name"] = m.memory.bytes_at(ptr, ln).decode("utf-8")
            m.regs[X.RAX] = 0
        m = X.Machine(img)
        # Populate .data.rel.ro 0x6403308[0..13] pointer table in statics
        for i in range(13):
            slot = 0x6403308 + i * 8
            m.memory.statics[slot] = rel[slot]
        vtable_va = X.HEAP_BASE + 0x300
        write_str_target = 0xF0000010
        m.slots[write_str_target] = hook_write_str
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, write_str_target)
        m.memory.put_bytes(vtable_va, bytes(vt))

        arg_va = X.HEAP_BASE + 0x100
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(arg_va, bytes([tag]))
        fmt_buf = bytearray(0x40)
        struct.pack_into("<Q", fmt_buf, 0x0, X.HEAP_BASE + 0x400)
        struct.pack_into("<Q", fmt_buf, 0x8, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))

        m.run(VA_INT_FMT, {X.RDI: arg_va, X.RSI: fmt_va})
        assert "name" in captured, f"IntegerType tag={tag} did not emit name"
        rows.append(("integer_type_fmt", str(tag), "ok", captured["name"], ""))
    return rows


def run_decode_error_fmt(img: X.Image) -> list[tuple]:
    rows = []
    # First verify <DecodeError as Display>::fmt (0x1609a70) delegates to 0x16087a0 via 0x64df6f0
    disp_seen = {}
    def hook_fmt_write(m: X.Machine):
        args_va = m.regs[X.RCX]
        fn_ptr = struct.unpack("<Q", m.memory.bytes_at(args_va + 8, 8))[0]
        disp_seen["fn_ptr"] = fn_ptr
        m.regs[X.RAX] = 0
    m0 = X.Machine(img)
    bind_slot(m0, SLOT_FMT_WRITE, hook_fmt_write, 5)
    fmt_va = X.HEAP_BASE + 0x200
    m0.memory.put_bytes(fmt_va, struct.pack("<QQ", X.HEAP_BASE + 0x400, X.HEAP_BASE + 0x300))
    m0.run(VA_ERR_DISPLAY, {X.RDI: X.HEAP_BASE + 0x100, X.RSI: fmt_va})
    assert disp_seen.get("fn_ptr") == VA_ERR_DEBUG, disp_seen
    rows.append(("decode_error_display", "delegate", "ok", f"0x{disp_seen['fn_ptr']:x}", "delegates_to_debug"))

    # Now emulate <&DecodeError as Debug>::fmt (0x16087a0) for all 18 tags 0..17
    for tag in range(18):
        tokens = []
        fields = []
        tuple_fields = [0]

        def hook_write_str(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            txt = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
            tokens.append(txt)
            m.regs[X.RAX] = 0

        def hook_debug_field(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            name = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
            fields.append(name)
            m.regs[X.RAX] = m.regs[X.RDI]

        def hook_debug_finish(m: X.Machine):
            m.regs[X.RAX] = 0

        def hook_tuple_field(m: X.Machine):
            tuple_fields[0] += 1
            m.regs[X.RAX] = m.regs[X.RDI]

        m = X.Machine(img)
        bind_slot(m, SLOT_DEBUG_FIELD, hook_debug_field, 10)
        bind_slot(m, SLOT_DEBUG_FINISH, hook_debug_finish, 11)
        for va_tf in (0x1608340, 0x1608670, 0x1609490):
            m.calls[va_tf] = hook_tuple_field

        # Also catch any extra GOT slots by binding known fmt/pad/debug helpers if needed
        vtable_va = X.HEAP_BASE + 0x300
        write_str_target = 0xF0000020
        m.slots[write_str_target] = hook_write_str
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, write_str_target)
        m.memory.put_bytes(vtable_va, bytes(vt))

        err_va = X.HEAP_BASE + 0x500
        ref_va = X.HEAP_BASE + 0x100
        fmt_va = X.HEAP_BASE + 0x200
        err_buf = bytearray(0x40)
        err_buf[0] = tag
        m.memory.put_bytes(err_va, bytes(err_buf))
        m.memory.put_bytes(ref_va, struct.pack("<Q", err_va))
        fmt_buf = bytearray(0x40)
        struct.pack_into("<Q", fmt_buf, 0x0, X.HEAP_BASE + 0x400)
        struct.pack_into("<Q", fmt_buf, 0x8, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))

        m.run(VA_ERR_DEBUG, {X.RDI: ref_va, X.RSI: fmt_va})
        variant_name = tokens[0] if tokens else ""
        assert variant_name, f"No variant name captured for DecodeError tag={tag}"
        note = ",".join(fields) if fields else (f"tuple({tuple_fields[0]})" if tuple_fields[0] else "unit")
        rows.append(("decode_error_debug", str(tag), "ok", variant_name, note))
    return rows


def run_varint_fn(img: X.Image, kind: str, va: int, width: int, endian: int, inputs: list[bytes]) -> list[tuple]:
    rows = []
    for raw in inputs:
        m = X.Machine(img)
        rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
        assert rel[0x64E7F78] == VA_COLD_INV_INT
        m.memory.statics[0x64E7F78] = VA_COLD_INV_INT
        m.real = frozenset({VA_COLD_INV_INT})
        out_va = X.HEAP_BASE + 0x100
        rdr_va = X.HEAP_BASE + 0x200
        buf_va = X.HEAP_BASE + 0x400
        m.memory.put_bytes(out_va, b"\x00" * 32)
        if raw:
            m.memory.put_bytes(buf_va, raw)
        m.memory.put_bytes(rdr_va, struct.pack("<QQ", buf_va, len(raw)))
        m.run(va, {X.RDI: out_va, X.RSI: rdr_va, X.RDX: endian})
        res = m.memory.bytes_at(out_va, 16)
        new_ptr, new_len = struct.unpack("<QQ", m.memory.bytes_at(rdr_va, 16))
        consumed = len(raw) - new_len
        assert new_ptr == buf_va + consumed
        tag = res[0]
        if tag == 0x12:
            val = struct.unpack("<I", res[4:8])[0] if width == 4 else struct.unpack("<Q", res[8:16])[0]
            rows.append((kind, raw.hex(), "ok", str(val), f"consumed={consumed}"))
        elif tag == 0x0:
            additional = struct.unpack("<Q", res[8:16])[0]
            rows.append((kind, raw.hex(), "err", f"UnexpectedEnd({additional})", f"consumed={consumed}"))
        elif tag == 0x3:
            exp_t, found_t = res[1], res[2]
            rows.append((kind, raw.hex(), "err", f"InvalidIntegerType({exp_t},{found_t})", f"consumed={consumed}"))
        else:
            raise AssertionError(f"Unexpected DecodeError tag {tag} for {kind} {raw.hex()}")
    return rows



def run_fast_varint_fn(img: X.Image, kind: str, va: int, width: int, slow_got: int, slow_va: int, cases: list[tuple[int, int, int, bytes]]) -> list[tuple]:
    rows = []
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    assert rel[0x64E7F78] == VA_COLD_INV_INT
    assert rel[slow_got] == slow_va
    for has_limit, limit, init_bytes, raw in cases:
        m = X.Machine(img)
        m.memory.statics[0x64E7F78] = VA_COLD_INV_INT
        m.memory.statics[slow_got] = slow_va
        m.real = frozenset({VA_COLD_INV_INT, slow_va})
        out_va = X.HEAP_BASE + 0x100
        dec_va = X.HEAP_BASE + 0x200
        buf_va = X.HEAP_BASE + 0x400
        m.memory.put_bytes(out_va, b"\x00" * 32)
        if raw:
            m.memory.put_bytes(buf_va, raw)
        m.memory.put_bytes(dec_va, struct.pack("<QQQQQ", has_limit, limit, buf_va, len(raw), init_bytes))
        m.run(va, {X.RDI: out_va, X.RSI: dec_va})
        res = m.memory.bytes_at(out_va, 16)
        _, _, new_ptr, new_len, new_bytes = struct.unpack("<QQQQQ", m.memory.bytes_at(dec_va, 40))
        consumed = len(raw) - new_len
        assert new_ptr == buf_va + consumed
        inp_spec = f"{has_limit}:{limit}:{init_bytes}:{raw.hex()}"
        tag = res[0]
        if tag == 0x12:
            val = struct.unpack("<I", res[4:8])[0] if width == 4 else struct.unpack("<Q", res[8:16])[0]
            rows.append((kind, inp_spec, "ok", str(val), f"consumed={consumed},claimed={new_bytes}"))
        elif tag == 0x0:
            additional = struct.unpack("<Q", res[8:16])[0]
            rows.append((kind, inp_spec, "err", f"UnexpectedEnd({additional})", f"consumed={consumed},claimed={new_bytes}"))
        elif tag == 0x2:
            rows.append((kind, inp_spec, "err", "LimitExceeded", f"consumed={consumed},claimed={new_bytes}"))
        elif tag == 0x3:
            exp_t, found_t = res[1], res[2]
            rows.append((kind, inp_spec, "err", f"InvalidIntegerType({exp_t},{found_t})", f"consumed={consumed},claimed={new_bytes}"))
        else:
            raise AssertionError(f"Unexpected tag {tag} for {kind} {inp_spec}")
    return rows

def generate() -> str:
    img = X.load_image()
    rows = []
    rows.extend(run_integer_type_fmt(img))
    rows.extend(run_decode_error_fmt(img))

    u32_inputs = [
        b"", b"\x00", b"\x01", b"\x7f", b"\xfa",
        b"\xfb", b"\xfb\x00", b"\xfb\x00\x00", b"\xfb\xfb\x00", b"\xfb\xff\x00", b"\xfb\x00\x01", b"\xfb\xff\xff", b"\xfb\x34\x12\x99",
        b"\xfc", b"\xfc\x01", b"\xfc\x01\x02", b"\xfc\x01\x02\x03",
        b"\xfc\x00\x00\x00\x00", b"\xfc\x00\x00\x01\x00", b"\xfc\x78\x56\x34\x12", b"\xfc\xff\xff\xff\xff", b"\xfc\x01\x00\x00\x80\xaa",
        b"\xfd", b"\xfd\x00\x00\x00", b"\xfd\xff\xff\xff",
        b"\xfe", b"\xfe\x00\x00\x00",
        b"\xff", b"\xff\x00",
    ]
    u64_inputs = u32_inputs[:-7] + [
        b"\xfd", b"\xfd\x00\x00\x00\x00\x00\x00\x00\x00", b"\xfd\xff\xff\xff\xff\x00\x00\x00\x00",
        b"\xfe", b"\xfe\x00\x00\x00",
        b"\xff", b"\xff\x00",
        b"\xfd\x01", b"\xfd\x01\x02\x03\x04", b"\xfd\x01\x02\x03\x04\x05\x06\x07",
        b"\xfd\x00\x00\x00\x00\x01\x00\x00\x00",
        b"\xfd\xef\xcd\xab\x89\x67\x45\x23\x01",
        b"\xfd\xff\xff\xff\xff\xff\xff\xff\x7f",
        b"\xfd\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\xfd\x01\x00\x00\x00\x00\x00\x00\x80\x55",
    ]
    rows.extend(run_varint_fn(img, "varint_u32_le", VA_VARINT_U32, 4, 0, u32_inputs))
    rows.extend(run_varint_fn(img, "varint_u32_be", VA_VARINT_U32, 4, 1, u32_inputs))
    rows.extend(run_varint_fn(img, "varint_u64_le", VA_VARINT_U64, 8, 0, u64_inputs))
    rows.extend(run_varint_fn(img, "varint_u64_be", VA_VARINT_U64, 8, 1, u64_inputs))
    rows.extend(run_varint_fn(img, "varint_usize_le", VA_VARINT_USIZE, 8, 0, u64_inputs))
    rows.extend(run_varint_fn(img, "varint_usize_be", VA_VARINT_USIZE, 8, 1, u64_inputs))


    fast_u32_cases = [
        (0, 0, 0, b"\x2a\x00\x00\x00\x00"),
        (0, 0, 0, b"\xfb\x34\x12\x00\x00"),
        (0, 0, 0, b"\xfc\x78\x56\x34\x12"),
        (0, 0, 0, b"\xfd\x00\x00\x00\x00\x00"),
        (0, 0, 0, b"\xfe\x00\x00\x00\x00\x00"),
        (0, 0, 0, b"\xff\x00\x00\x00\x00\x00"),
        (0, 0, 0, b"\xfd\x00\x00\x00"),
        (0, 0, 0, b"\xfb\x01"),
        (1, 3, 0, b"\x2a\x00\x00\x00\x00"),
        (1, 4, 0, b"\x2a\x00\x00\x00\x00"),
    ]
    fast_u64_cases = [
        (0, 0, 0, b"\x2a" + b"\x00" * 8),
        (0, 0, 0, b"\xfb\x34\x12" + b"\x00" * 6),
        (0, 0, 0, b"\xfc\x78\x56\x34\x12" + b"\x00" * 4),
        (0, 0, 0, b"\xfd\x01\x02\x03\x04\x05\x06\x07\x08"),
        (0, 0, 0, b"\xfe" + b"\x00" * 8),
        (0, 0, 0, b"\xff" + b"\x00" * 8),
        (0, 0, 0, b"\xfe\x00\x00\x00"),
        (0, 0, 0, b"\xfd\x01\x02\x03"),
        (1, 7, 0, b"\x2a" + b"\x00" * 8),
        (1, 8, 0, b"\x2a" + b"\x00" * 8),
    ]
    rows.extend(run_fast_varint_fn(img, "decoder_u32", VA_FAST_U32, 4, 0x64E7F70, VA_VARINT_U32, fast_u32_cases))
    rows.extend(run_fast_varint_fn(img, "decoder_u64", VA_FAST_U64, 8, 0x64E6C38, VA_VARINT_U64, fast_u64_cases))
    rows.extend(run_fast_varint_fn(img, "decoder_usize", VA_FAST_USIZE, 8, 0x64E7F80, VA_VARINT_USIZE, fast_u64_cases))

    lines = ["kind\tinput\tstatus\toutput\tnote"]
    for r in rows:
        lines.append("\t".join(r))
    return "\n".join(lines) + "\n"


def main() -> int:
    text = generate()
    if "--write" in sys.argv:
        OUT.write_text(text)
        print(f"WROTE {OUT} ({len(text.splitlines()) - 1} vectors)")
        return 0
    if not OUT.is_file():
        print(f"MISSING {OUT}", file=sys.stderr)
        return 1
    if OUT.read_text() != text:
        print(f"MISMATCH in {OUT}", file=sys.stderr)
        return 1
    print(f"OK: {len(text.splitlines()) - 1} emulated #115 serialization vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
