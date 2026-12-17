#!/usr/bin/env python3
"""RE-015 node #115: emulated #115 machine-code differential vectors for constants behavior closure.

Runs pinned node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the binary is never executed; its bytes are read as data after the SHA-256 check in x86_115):

  A. AwsName::fmt (0x1774e60..0x17754f1): all 79 discriminants 0..78 -> exact formatted &str.
  B. AwsName::from_str (0x1775500..0x1775dc6): all 79 valid names + 45 boundary/invalid strings
     -> exact Ok(tag) or Err(VariantNotFound).
  C. scheduled_factor (0x15474d0..0x1547529): all 79 tags 0..78 fast path -> exact f64 IEEE-754
     bits in xmm0, plus uninitialized slow-path Once::call_once_force dispatch verification.
  D. StaticConfig::new (0x17785f0..0x177876f): valid directory configurations (checking exact
     home_dir, cham_dir, code_dir="{cham_dir}/code", aws_name struct fields) plus Err/non-dir
     panic paths (checking exact panic dispatch to "cham_dir does not exist: " @ 0x445b89).
  E. ChainName RMP visit_str (0x14be010..0x14be0a6) & SpotMarkKind RMP visit_str
     (0x22e20d0..0x22e213e): all valid names + unknown-variant inputs proving exact
     serde::de::Error::unknown_variant dispatch and expected-variant slice tables
     (0x63f8748 len 4 and 0x642d150 len 3).

    python3 research/work-items/RE-015-node115-constants-behavior-emulation/emulate.py          # check
    python3 research/work-items/RE-015-node115-constants-behavior-emulation/emulate.py --write  # regenerate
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
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

VA_AWS_FMT = 0x1774E60
VA_AWS_FROM_STR = 0x1775500
VA_SCHED_FACTOR = 0x15474D0
VA_STATIC_NEW = 0x17785F0
VA_CHAIN_VISIT = 0x14BE010
VA_SPOT_VISIT = 0x22E20D0

SLOT_FMT_PAD = 0x64DF720
SLOT_STATIC_PTR = 0x64E0918
SLOT_ONCE_FORCE = 0x64DF9F0
SLOT_HOME_DIR = 0x64E23E8
SLOT_CHAM_DIR = 0x64E23F0
SLOT_METADATA = 0x64E0930
SLOT_FORMAT_STR = 0x64DF6E8
SLOT_READ_CONF = 0x64E2418
SLOT_PANIC_FMT = 0x64DF6B8
SLOT_DEALLOC = 0x64DF4A0
VA_DROP_IO_ERR = 0x1778770
VA_CHAIN_UNK = 0x14A1970
VA_SPOT_UNK = 0x17FBBA0


def read_str_table(img: X.Image, table_va: int, count: int) -> list[str]:
    out = []
    for i in range(count):
        entry_va = table_va + i * 16
        rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
        ptr = rel.get(entry_va)
        if ptr is None:
            ptr = struct.unpack_from("<Q", img.blob, img.offset(entry_va))[0]
        length = struct.unpack_from("<Q", img.blob, img.offset(entry_va + 8))[0]
        raw = img.blob[img.offset(ptr):img.offset(ptr) + length]
        out.append(raw.decode("utf-8"))
    return out


def bind_slot(m: X.Machine, slot_va: int, hook, sentinel_id: int) -> None:
    target = 0xF0000000 + sentinel_id * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook


def run_aws_fmt(img: X.Image) -> tuple[list[tuple], list[str]]:
    rows = []
    names = []
    for tag in range(79):
        captured = {}
        def hook_pad(m: X.Machine):
            ptr = m.regs[X.RSI]
            ln = m.regs[X.RDX]
            captured["text"] = m.memory.bytes_at(ptr, ln).decode("utf-8")
            m.regs[X.RAX] = 0
        m = X.Machine(img)
        bind_slot(m, SLOT_FMT_PAD, hook_pad, 1)
        arg_va = X.HEAP_BASE + 0x100
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(arg_va, bytes([tag]))
        m.memory.put_bytes(fmt_va, b"\x00" * 64)
        m.run(VA_AWS_FMT, {X.RDI: arg_va, X.RSI: fmt_va})
        assert "text" in captured, f"AwsName::fmt did not reach Formatter::pad for tag={tag}"
        names.append(captured["text"])
        rows.append(("aws_fmt", str(tag), "ok", captured["text"], ""))
    return rows, names


def run_aws_from_str(img: X.Image, valid_names: list[str]) -> list[tuple]:
    rows = []
    invalid_cases = [
        "", " ", "ec", "EC", "Ec ", " Ec", "Ec\n", "Ec\x00", "E", "Ecx",
        "NodeMainnet", "nodemainnet", "NodeMainnet ", "NodeTestnet99",
        "NvTestnet ", "NvTestnet\t", "NvTestne", "NvTestnett",
        "DummyTokyo0", "DummyTokyo99", "UnknownAws", "Local", "Mainnet", "Testnet",
        "Sandbox", "Spot", "Mark", "ExternalPerp", "a" * 3, "a" * 16, "a" * 64, "a" * 200,
        "ValidatorMainnet", "ApiMainnet", "RpcMainnet", "ArchiveMainnet",
        "Ec2", "Aws", "Tokyo", "Singapore", "Frankfurt", "Virginia", "Dublin",
        "NodeMainnet\r", "\xff",
    ]
    all_inputs = [(n, True) for n in valid_names] + [(s, False) for s in invalid_cases if s not in set(valid_names)]
    for s, expect_ok in all_inputs:
        raw = s.encode("utf-8") if s != "\xff" else b"\xff"
        m = X.Machine(img)
        buf_va = X.HEAP_BASE + 0x400
        m.memory.put_bytes(buf_va, raw + b"\x00" * 16)
        m.run(VA_AWS_FROM_STR, {X.RDI: buf_va, X.RSI: len(raw)})
        al = m.regs[X.RAX] & 0xFF
        if al < 79:
            status, out = "ok", str(al)
        else:
            status, out = "err", f"VariantNotFound(raw={al})"
        if expect_ok:
            assert status == "ok", f"Expected ok for {s!r}, got {status} {out}"
        else:
            assert status == "err", f"Expected err for {s!r}, got {status} {out}"
        safe_note = s.replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r").replace("\x00", "\\0") if s != "\xff" else "<0xff>"
        rows.append(("aws_from_str", raw.hex(), status, out, safe_note))
    return rows


def run_scheduled_factor(img: X.Image) -> list[tuple]:
    rows = []
    static_va = X.HEAP_BASE + 0x1000
    for tag in range(79):
        m = X.Machine(img)
        m.memory.statics[SLOT_STATIC_PTR] = static_va
        buf = bytearray(0x60)
        buf[0x48] = tag
        struct.pack_into("<I", buf, 0x50, 0)
        m.memory.put_bytes(static_va, bytes(buf))
        m.run(VA_SCHED_FACTOR, {})
        bits = m.xmm[0] & 0xFFFFFFFFFFFFFFFF
        val = struct.unpack("<d", struct.pack("<Q", bits))[0]
        rows.append(("scheduled_factor", str(tag), "ok", f"0x{bits:016x}", repr(val)))

    forced = {}
    def hook_once_force(m: X.Machine):
        forced["rdi"] = m.regs[X.RDI]
        forced["esi"] = m.regs[X.RSI] & 0xFFFFFFFF
        forced["rcx"] = m.regs[X.RCX]
        forced["r8"] = m.regs[X.R8]
        m.memory.put_bytes(static_va + 0x48, bytes([17]))
        m.memory.put_bytes(static_va + 0x50, struct.pack("<I", 0))
    m = X.Machine(img)
    m.memory.statics[SLOT_STATIC_PTR] = static_va
    bind_slot(m, SLOT_ONCE_FORCE, hook_once_force, 2)
    buf = bytearray(0x60)
    buf[0x48] = 0
    struct.pack_into("<I", buf, 0x50, 1)
    m.memory.put_bytes(static_va, bytes(buf))
    m.run(VA_SCHED_FACTOR, {})
    bits = m.xmm[0] & 0xFFFFFFFFFFFFFFFF
    assert forced.get("esi") == 1 and forced.get("rcx") == 0x6411220 and forced.get("r8") == 0x6411248, forced
    rows.append(("scheduled_factor_force", "init_tag=17", "ok", f"0x{bits:016x}", f"vtable=0x{forced["rcx"]:x},loc=0x{forced["r8"]:x}"))
    return rows


def run_static_config_new(img: X.Image) -> list[tuple]:
    rows = []
    cases = [
        ("ok_cham", "/home/node", "/home/node/cham", "dir", 0x41ED, 0),
        ("ok_hl", "/home/hluser", "/home/hluser/hl", "dir", 0x41FF, 17),
        ("ok_empty_home", "", "/hl", "dir", 0x41C0, 78),
        ("ok_nested", "/var/lib/hl", "/var/lib/hl/cham", "dir", 0x41ED, 42),
        ("err_missing", "/home/node", "/home/node/hl", "err", 0, 0),
        ("err_regfile", "/home/node", "/home/node/cham", "nondir", 0x81A4, 0),
        ("err_symlink", "/home/node", "/home/node/cham", "nondir", 0xA1FF, 0),
        ("err_fifo", "/home/node", "/home/node/cham", "nondir", 0x11A4, 0),
    ]
    for name, home_s, cham_s, mode_kind, st_mode, aws_tag in cases:
        heap_alloc = [X.HEAP_BASE + 0x20000]
        def alloc_str(m: X.Machine, s: str) -> tuple[int, int, int]:
            b = s.encode("utf-8")
            p = heap_alloc[0]
            heap_alloc[0] += ((len(b) + 31) // 32) * 32
            if b:
                m.memory.put_bytes(p, b)
            return (len(b), p, len(b))

        events = {}
        def hook_home(m: X.Machine):
            out = m.regs[X.RDI]
            cap, ptr, ln = alloc_str(m, home_s)
            m.memory.put_bytes(out, struct.pack("<QQQ", cap, ptr, ln))
            m.regs[X.RAX] = out

        def hook_cham(m: X.Machine):
            out = m.regs[X.RDI]
            in_ptr, in_len = m.regs[X.RSI], m.regs[X.RDX]
            got_home = m.memory.bytes_at(in_ptr, in_len).decode("utf-8") if in_len else ""
            assert got_home == home_s, (got_home, home_s)
            cap, ptr, ln = alloc_str(m, cham_s)
            m.memory.put_bytes(out, struct.pack("<QQQ", cap, ptr, ln))
            m.regs[X.RAX] = out

        def hook_meta(m: X.Machine):
            out = m.regs[X.RDI]
            in_ptr, in_len = m.regs[X.RSI], m.regs[X.RDX]
            got_cham = m.memory.bytes_at(in_ptr, in_len).decode("utf-8") if in_len else ""
            assert got_cham == cham_s, (got_cham, cham_s)
            buf = bytearray(0xA0)
            if mode_kind == "err":
                struct.pack_into("<I", buf, 0x0, 2)
                struct.pack_into("<Q", buf, 0x8, 0xBEEF)
            else:
                struct.pack_into("<I", buf, 0x0, 0)
                struct.pack_into("<I", buf, 0x38, st_mode)
            m.memory.put_bytes(out, bytes(buf))
            m.regs[X.RAX] = out

        def hook_format(m: X.Machine):
            out = m.regs[X.RDI]
            events["fmt_piece_va"] = m.regs[X.RSI]
            code_s = f"{cham_s}/code"
            cap, ptr, ln = alloc_str(m, code_s)
            m.memory.put_bytes(out, struct.pack("<QQQ", cap, ptr, ln))
            m.regs[X.RAX] = out

        def hook_read_conf(m: X.Machine):
            in_ptr, in_len = m.regs[X.RDI], m.regs[X.RSI]
            got_code = m.memory.bytes_at(in_ptr, in_len).decode("utf-8")
            events["code_dir_arg"] = got_code
            m.regs[X.RAX] = aws_tag

        def hook_panic(m: X.Machine):
            events["panic_piece_va"] = m.regs[X.RDI]
            events["panic_loc_va"] = m.regs[X.RDX]
            raise X.Panicked("cham_dir_panic")

        def hook_drop_err(m: X.Machine):
            events["dropped_err"] = m.regs[X.RDI]

        def hook_dealloc(m: X.Machine):
            pass

        m = X.Machine(img)
        m.calls[VA_DROP_IO_ERR] = hook_drop_err
        bind_slot(m, SLOT_HOME_DIR, hook_home, 10)
        bind_slot(m, SLOT_CHAM_DIR, hook_cham, 11)
        bind_slot(m, SLOT_METADATA, hook_meta, 12)
        bind_slot(m, SLOT_FORMAT_STR, hook_format, 13)
        bind_slot(m, SLOT_READ_CONF, hook_read_conf, 14)
        bind_slot(m, SLOT_PANIC_FMT, hook_panic, 15)
        bind_slot(m, SLOT_DEALLOC, hook_dealloc, 16)

        ret_va = X.HEAP_BASE + 0x10000
        m.memory.put_bytes(ret_va, b"\x00" * 0x60)
        try:
            m.run(VA_STATIC_NEW, {X.RDI: ret_va})
            assert mode_kind == "dir", f"Expected panic for {name}"
            h_cap, h_ptr, h_len = struct.unpack("<QQQ", m.memory.bytes_at(ret_va, 24))
            c_cap, c_ptr, c_len = struct.unpack("<QQQ", m.memory.bytes_at(ret_va + 24, 24))
            d_cap, d_ptr, d_len = struct.unpack("<QQQ", m.memory.bytes_at(ret_va + 48, 24))
            tag_out = m.memory.bytes_at(ret_va + 72, 1)[0]
            h_out = m.memory.bytes_at(h_ptr, h_len).decode("utf-8") if h_len else ""
            c_out = m.memory.bytes_at(c_ptr, c_len).decode("utf-8") if c_len else ""
            d_out = m.memory.bytes_at(d_ptr, d_len).decode("utf-8") if d_len else ""
            assert (h_out, c_out, d_out, tag_out) == (home_s, cham_s, f"{cham_s}/code", aws_tag)
            rows.append(("static_config_new", name, "ok", f"{h_out}|{c_out}|{d_out}|{tag_out}", f"st_mode=0x{st_mode:x}"))
        except X.Panicked:
            assert mode_kind != "dir", f"Unexpected panic for {name}"
            assert events.get("panic_piece_va") == 0x445B89 and events.get("panic_loc_va") == 0x6411438, events
            if mode_kind == "err":
                assert events.get("dropped_err") == 0xBEEF
            rows.append(("static_config_new", name, "panic", f"piece=0x{events["panic_piece_va"]:x},loc=0x{events["panic_loc_va"]:x}", f"kind={mode_kind},st_mode=0x{st_mode:x}"))
    return rows


def run_codec_visitors(img: X.Image) -> list[tuple]:
    rows = []
    chain_expected = read_str_table(img, 0x63F8748, 4)
    assert chain_expected == ["Local", "Sandbox", "Testnet", "Mainnet"], chain_expected
    for s in ["Local", "Sandbox", "Testnet", "Mainnet", "", "local", "MAINNET", "Local ", "Testnet2", "Devnet", "Mainne", "Sandbox\x00"]:
        unk = {}
        def hook_unk(m: X.Machine):
            ln = m.regs[X.RDX]
            unk["recv"] = m.memory.bytes_at(m.regs[X.RSI], ln).decode("utf-8") if ln else ""
            unk["tbl"] = m.regs[X.RCX]
            unk["cnt"] = m.regs[X.R8]
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<H", 0xFFFF))
            m.regs[X.RAX] = m.regs[X.RDI]
        m = X.Machine(img)
        m.calls[VA_CHAIN_UNK] = hook_unk
        out_va = X.HEAP_BASE + 0x100
        in_va = X.HEAP_BASE + 0x200
        raw = s.encode("utf-8")
        m.memory.put_bytes(out_va, b"\x00" * 32)
        m.memory.put_bytes(in_va, raw + b"\x00" * 16)
        m.run(VA_CHAIN_VISIT, {X.RDI: out_va, X.RSI: in_va, X.RDX: len(raw)})
        word = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
        if unk:
            assert unk["tbl"] == 0x63F8748 and unk["cnt"] == 4 and unk["recv"] == s
            rows.append(("chain_visit_str", raw.hex(), "err", f"unknown_variant(tbl=0x{unk["tbl"]:x},n={unk["cnt"]})", ",".join(chain_expected)))
        else:
            assert (word & 0xFF) == 9
            rows.append(("chain_visit_str", raw.hex(), "ok", str(word >> 8), s))

    spot_expected = read_str_table(img, 0x642D150, 3)
    assert spot_expected == ["Spot", "Mark", "ExternalPerp"], spot_expected
    for s in ["Spot", "Mark", "ExternalPerp", "", "spot", "MARK", "Spot ", "ExternalPerp2", "Perp", "Oracle", "ExternalPer", "Mark\x00"]:
        unk = {}
        def hook_unk2(m: X.Machine):
            ln = m.regs[X.RDX]
            unk["recv"] = m.memory.bytes_at(m.regs[X.RSI], ln).decode("utf-8") if ln else ""
            unk["tbl"] = m.regs[X.RCX]
            unk["cnt"] = m.regs[X.R8]
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<H", 0xFFFF))
            m.regs[X.RAX] = m.regs[X.RDI]
        m = X.Machine(img)
        m.calls[VA_SPOT_UNK] = hook_unk2
        out_va = X.HEAP_BASE + 0x100
        in_va = X.HEAP_BASE + 0x200
        raw = s.encode("utf-8")
        m.memory.put_bytes(out_va, b"\x00" * 32)
        m.memory.put_bytes(in_va, raw + b"\x00" * 16)
        m.run(VA_SPOT_VISIT, {X.RDI: out_va, X.RSI: in_va, X.RDX: len(raw)})
        word = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
        if unk:
            assert unk["tbl"] == 0x642D150 and unk["cnt"] == 3 and unk["recv"] == s
            rows.append(("spot_mark_visit_str", raw.hex(), "err", f"unknown_variant(tbl=0x{unk["tbl"]:x},n={unk["cnt"]})", ",".join(spot_expected)))
        else:
            assert (word & 0xFF) == 9
            rows.append(("spot_mark_visit_str", raw.hex(), "ok", str(word >> 8), s))
    return rows


def generate() -> str:
    img = X.load_image()
    rows = []
    fmt_rows, names = run_aws_fmt(img)
    rows.extend(fmt_rows)
    rows.extend(run_aws_from_str(img, names))
    rows.extend(run_scheduled_factor(img))
    rows.extend(run_static_config_new(img))
    rows.extend(run_codec_visitors(img))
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
    actual = OUT.read_text()
    if actual != text:
        print(f"MISMATCH in {OUT}", file=sys.stderr)
        return 1
    print(f"OK: {len(text.splitlines()) - 1} emulated #115 constants vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
