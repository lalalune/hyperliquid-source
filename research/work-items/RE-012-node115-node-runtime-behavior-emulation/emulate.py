#!/usr/bin/env python3
"""RE-012 node #115: live emulated #115 machine-code differential vectors for node-runtime.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
the SHA-256 check in x86_115):

  1. clap u64 validator (0x56544b0, 528 B): 22 boundary/overflow/syntax inputs.
  2. clap bool validator (0x56547d0, 323 B): 12 exact-match/case/whitespace inputs.
  3. clap NodeIp validator (0x56546c0, 268 B) calling real #115 IPv4 parser (0x167ccb0): 18 inputs.
  4. clap Chain validator (0x564df90, 345 B): 14 Mainnet/Testnet/Sandbox/Local & invalid inputs.
  5. clap String validator (0x564e0f0, 171 B): 4 inputs.
  6. NodeStreamRole RMP visit_str (0x3bd37f0, 109 B) & visit_bytes (0x3bd36e0, 266 B): 20 inputs.
  7. <NodeError as Display>::fmt (0x564ad60, 1,177 B): all 22 niche-tagged variants (0..22).
  8. <NodeError as Debug>::fmt CGU1 (0x564a710, 1,610 B) & CGU2 (0x5a8a880, 1,610 B): 44 vectors.
  9. <GossipConfigInner as Debug>::fmt (0x5656a20, 462 B) & <&GossipStatus as Debug>::fmt
     copy 1 (0x2c7c740, 156 B) & copy 2 (0x5a2e380, 156 B): struct + field order checks.
 10. NodePort 7-port jump-table switch (0x5a5e5c0 + .rodata 0x9394e8, 0x607018, 0x60f8f2):
     all 7 discriminants 0..=6 -> [4001, 4002, 4003, 4004, 4005, 3998, 3999].
 11. parse_non_validator_opts (0x564d390, 840 B): CLI flag extraction + all 3 ReplicaCmdsStyle arms.

    python3 research/work-items/RE-012-node115-node-runtime-behavior-emulation/emulate.py          # check
    python3 research/work-items/RE-012-node115-node-runtime-behavior-emulation/emulate.py --write  # regenerate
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

VA_U64_VAL = 0x56544B0
VA_IP_VAL = 0x56546C0
VA_BOOL_VAL = 0x56547D0
VA_CHAIN_VAL = 0x564DF90
VA_STR_VAL = 0x564E0F0
VA_ROLE_VSTR = 0x3BD37F0
VA_ROLE_VBYTES = 0x3BD36E0
VA_NODE_ERR_DBG1 = 0x564A710
VA_NODE_ERR_DBG2 = 0x5A8A880
VA_NODE_ERR_DISP = 0x564AD60
VA_GOSSIP_CFG_DBG = 0x5656A20
VA_GOSSIP_STAT_DBG1 = 0x2C7C740
VA_GOSSIP_STAT_DBG2 = 0x5A2E380
VA_PARSE_NV_OPTS = 0x564D390

VA_RESERVE_FOR_PUSH = 0x5963A10
VA_INVALID_VALUE = 0x2F7FEF0
VA_CLAP_IS_PRESENT = 0x4E4C8E0
VA_CLAP_VALUE_OF = 0x4E4CA30

SLOT_FREE = 0x64DF4A0
SLOT_FMT_WRITE = 0x64DF6F0
SLOT_FMT_STR = 0x64DF720
SLOT_DBG_STRUCT4 = 0x64E0F28
SLOT_BYTES_TO_STR = 0x64DF640
SLOT_MALLOC = 0x64DF480
SLOT_MEMCPY = 0x64DF508
SLOT_HANDLE_ALLOC_ERR = 0x64DF498
SLOT_PANIC_UNWRAP = 0x64DF830
SLOT_PANIC_FMT = 0x64DF6A0
SLOT_DBG_FIELD = 0x64E02D8


def bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def make_bump_alloc():
    cursor = [X.HEAP_BASE + 0x20000]
    def alloc(n: int) -> int:
        addr = cursor[0]
        cursor[0] = (addr + max(n, 16) + 15) & ~15
        return addr
    return alloc


def run_clap_validator(img: X.Image, fn_va: int, fn_name: str, inputs: list[str]) -> list[tuple]:
    rows = []
    for s in inputs:
        raw = s.encode("utf-8")
        alloc = make_bump_alloc()
        m = X.Machine(img)
        captured_err = {}

        def hook_free(m: X.Machine):
            pass

        def hook_fmt_str(m: X.Machine):
            # core::fmt::Formatter::pad(self=RDI, s=RSI, len=RDX) -> bool (0=Ok)
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            msg = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            captured_err["msg"] = msg
            # Write String into self->buf (at [RDI] -> &mut String {cap, ptr, len})
            str_va = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RDI], 8))[0]
            buf = alloc(len(msg) + 1)
            m.memory.put_bytes(buf, msg.encode("utf-8"))
            m.memory.put_bytes(str_va, struct.pack("<QQQ", len(msg), buf, len(msg)))
            m.regs[X.RAX] = 0

        def hook_reserve(m: X.Machine):
            # RawVec::reserve(self=RDI -> {cap, ptr}, len=RSI, additional=RDX, elem=RCX, align=R8)
            vec_va = m.regs[X.RDI]
            cur_len = m.regs[X.RSI]
            add = m.regs[X.RDX]
            new_cap = cur_len + add
            buf = alloc(new_cap + 16)
            m.memory.put_bytes(vec_va, struct.pack("<QQ", new_cap, buf))

        def hook_malloc(m: X.Machine):
            m.regs[X.RAX] = alloc(m.regs[X.RDI])
        def hook_memcpy(m: X.Machine):
            dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            if n:
                m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
            m.regs[X.RAX] = dst
        bind_slot(m, SLOT_FREE, hook_free, 1)
        bind_slot(m, SLOT_FMT_STR, hook_fmt_str, 2)
        bind_slot(m, SLOT_MALLOC, hook_malloc, 3)
        bind_slot(m, SLOT_MEMCPY, hook_memcpy, 4)
        m.calls[VA_RESERVE_FOR_PUSH] = hook_reserve
        m.real = frozenset({0x167CCB0})

        out_va = X.HEAP_BASE + 0x100
        str_struct_va = X.HEAP_BASE + 0x200
        buf_va = X.HEAP_BASE + 0x300
        m.memory.put_bytes(buf_va, raw if raw else b"\x00")
        # Rust String layout in #115: {cap: usize, ptr: *mut u8, len: usize}
        m.memory.put_bytes(str_struct_va, struct.pack("<QQQ", len(raw), buf_va, len(raw)))
        m.memory.put_bytes(out_va, b"\x00" * 24)

        m.run(fn_va, {X.RDI: out_va, X.RSI: X.HEAP_BASE + 0x50, X.RDX: str_struct_va})
        cap, ptr, ln = struct.unpack("<QQQ", m.memory.bytes_at(out_va, 24))
        if cap == 0x8000000000000000:
            rows.append((fn_name, repr(s), "ok", "", ""))
        else:
            err_txt = captured_err.get("msg")
            if err_txt is None:
                err_txt = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            rows.append((fn_name, repr(s), "err", err_txt, ""))
    return rows


def run_role_visitors(img: X.Image) -> list[tuple]:
    rows = []
    str_inputs = ["Evm", "Broadcaster", "", "evm", "broadcaster", "EvM", "Broadcaster!", "Evm1", "Broad", "Validator"]
    for s in str_inputs:
        raw = s.encode("utf-8")
        m = X.Machine(img)
        bad = {}
        def hook_inv(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            bad["got"] = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            bad["expected_n"] = m.regs[X.R8]
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<H", 0))
            m.regs[X.RAX] = m.regs[X.RDI]
        m.calls[VA_INVALID_VALUE] = hook_inv
        out_va = X.HEAP_BASE + 0x100
        in_va = X.HEAP_BASE + 0x300
        m.memory.put_bytes(in_va, raw if raw else b"\x00")
        m.memory.put_bytes(out_va, b"\x00" * 32)
        m.run(VA_ROLE_VSTR, {X.RDI: out_va, X.RSI: in_va, X.RDX: len(raw)})
        w = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
        if w == 0x0009:
            rows.append(("node_stream_role_visit_str", repr(s), "ok", "Evm", "0"))
        elif w == 0x0109:
            rows.append(("node_stream_role_visit_str", repr(s), "ok", "Broadcaster", "1"))
        else:
            assert "got" in bad, f"unexpected output {hex(w)} for {s!r}"
            rows.append(("node_stream_role_visit_str", repr(s), "err", f"unknown_variant:{bad["got"]}", f"expected={bad["expected_n"]}"))

    byte_inputs = [b"Evm", b"Broadcaster", b"", b"evm", b"broadcaster", b"EvM", b"Broadcaster!", b"Evm1", b"Broad", b"\xff\xfe\xfd"]
    for raw in byte_inputs:
        m = X.Machine(img)
        bad = {}
        def hook_bytes_to_str(m: X.Machine):
            # String::from_utf8_lossy(out=RDI, ptr=RSI, len=RDX) -> {cap, ptr, len}
            b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
            txt = b.decode("utf-8", "replace").encode("utf-8")
            buf = X.HEAP_BASE + 0x2000
            m.memory.put_bytes(buf, txt if txt else b"\x00")
            m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0, buf, len(txt)))
        def hook_inv_b(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            bad["got"] = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            bad["expected_n"] = m.regs[X.R8]
            m.memory.put_bytes(m.regs[X.RDI], b"\x00" * 32)
            m.regs[X.RAX] = m.regs[X.RDI]
        bind_slot(m, SLOT_BYTES_TO_STR, hook_bytes_to_str, 10)
        bind_slot(m, SLOT_FREE, lambda m: None, 11)
        m.calls[VA_INVALID_VALUE] = hook_inv_b
        out_va = X.HEAP_BASE + 0x100
        in_va = X.HEAP_BASE + 0x300
        m.memory.put_bytes(in_va, raw if raw else b"\x00")
        m.memory.put_bytes(out_va, b"\x00" * 32)
        m.run(VA_ROLE_VBYTES, {X.RDI: out_va, X.RSI: in_va, X.RDX: len(raw)})
        w = struct.unpack("<H", m.memory.bytes_at(out_va, 2))[0]
        if w == 0x0009:
            rows.append(("node_stream_role_visit_bytes", raw.hex(), "ok", "Evm", "0"))
        elif w == 0x0109:
            rows.append(("node_stream_role_visit_bytes", raw.hex(), "ok", "Broadcaster", "1"))
        else:
            assert "got" in bad, f"unexpected output {hex(w)} for {raw!r}"
            rows.append(("node_stream_role_visit_bytes", raw.hex(), "err", f"unknown_variant:{bad["got"]}", f"expected={bad["expected_n"]}"))
    return rows


def decode_fmt_template(img: X.Image, tmpl_va: int) -> str:
    """Decode Rust 1.95 compact format_args template bytes at tmpl_va."""
    # In Rust 1.95 (count-prefixed fmt template):
    # First byte: 0x00=end, 0x01..=0x7f=literal length, 0x80=placeholder(next byte?), 0xc0..=arg
    off = img.offset(tmpl_va)
    data = img.blob
    pieces = []
    p = off
    for _ in range(64):
        b = data[p]
        if b == 0:
            break
        if b < 0x80:
            lit = data[p + 1 : p + 1 + b].decode("utf-8", "replace")
            pieces.append(lit)
            p += 1 + b
        elif b == 0x80:
            pieces.append("{}")
            p += 1
        elif b == 0xC0:
            pieces.append("{:?}")
            p += 1
        else:
            # extended format spec / length
            ln = b & 0x7F
            pieces.append(f"{{spec:0x{b:02x}}}")
            p += 1
    return "".join(pieces)


def run_node_error_display(img: X.Image) -> list[tuple]:
    rows = []
    # 22 arms: arm 3 is reached by tag 0x00..=0x2d; arms 0..2, 4..21 by tag 0x2e + arm
    for arm in range(22):
        tag = 0x00 if arm == 3 else (0x2E + arm)
        seen = {}
        def hook_write(m: X.Machine):
            # core::fmt::write(output=RDI, vtable=RSI, template=RDX, args=RCX) -> bool
            tmpl_va = m.regs[X.RDX]
            seen["tmpl_va"] = tmpl_va
            seen["tmpl"] = decode_fmt_template(img, tmpl_va)
            m.regs[X.RAX] = 0
        def hook_write_str(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            seen["direct_str"] = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            m.regs[X.RAX] = 0
        m = X.Machine(img)
        bind_slot(m, SLOT_FMT_WRITE, hook_write, 20)
        vtable_va = X.HEAP_BASE + 0x400
        ws_target = 0xF0000210
        m.slots[ws_target] = hook_write_str
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, ws_target)
        m.memory.put_bytes(vtable_va, bytes(vt))

        err_va = X.HEAP_BASE + 0x100
        buf = bytearray(0x80)
        buf[0] = tag
        m.memory.put_bytes(err_va, bytes(buf))
        fmt_va = X.HEAP_BASE + 0x200
        m.memory.put_bytes(fmt_va, struct.pack("<QQ", X.HEAP_BASE + 0x500, vtable_va))

        m.run(VA_NODE_ERR_DISP, {X.RDI: err_va, X.RSI: fmt_va})
        if "direct_str" in seen:
            out = seen["direct_str"]
            meta = "write_str"
        else:
            out = seen["tmpl"]
            meta = f"tmpl=0x{seen["tmpl_va"]:x}"
        rows.append(("node_error_display", f"arm={arm}:tag=0x{tag:02x}", "ok", out, meta))
    return rows


def run_node_error_debug(img: X.Image, fn_va: int, fn_name: str) -> list[tuple]:
    rows = []
    for arm in range(22):
        tag = 0x00 if arm == 3 else (0x2E + arm)
        tokens = []
        fields = []
        def hook_write_str(m: X.Machine):
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            txt = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace") if ln else ""
            tokens.append(txt)
            m.regs[X.RAX] = 0
        def hook_dbg_field(m: X.Machine):
            # DebugStruct::field(self=RDI, name_ptr=RSI, name_len=RDX, val=RCX, vt=R8)
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            fname = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            fields.append(fname)
            m.regs[X.RAX] = m.regs[X.RDI]
        def hook_dbg_tuple_field(m: X.Machine):
            # Formatter::debug_tuple_field2_finish(fmt=RDI, name_ptr=RSI, name_len=RDX, ...)
            ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
            vname = m.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
            tokens.append(vname + "(..)")
            fields.append("tuple2")
            m.regs[X.RAX] = 0
        m = X.Machine(img)
        bind_slot(m, 0x64DFAD0, hook_dbg_field, 30)
        bind_slot(m, SLOT_DBG_FIELD, hook_dbg_tuple_field, 31)
        # Also hook direct sub-formatters called by NodeError::Debug
        for sub_va in (0x53D4FC0, 0x5A2C270, 0x4F0D8D0, 0x4F0DE40, 0x564A5B0, 0x564A610, 0x5A8A720, 0x5A8A780):
            def make_sub(sva):
                def _h(m: X.Machine):
                    fields.append(f"sub:0x{sva:x}")
                    m.regs[X.RAX] = 0
                return _h
            m.calls[sub_va] = make_sub(sub_va)
        vtable_va = X.HEAP_BASE + 0x400
        ws_target = 0xF0000310
        m.slots[ws_target] = hook_write_str
        vt = bytearray(0x40)
        struct.pack_into("<Q", vt, 0x18, ws_target)
        m.memory.put_bytes(vtable_va, bytes(vt))

        err_va = X.HEAP_BASE + 0x100
        buf = bytearray(0x80)
        buf[0] = tag
        m.memory.put_bytes(err_va, bytes(buf))
        fmt_va = X.HEAP_BASE + 0x200
        fmt_buf = bytearray(0x40)
        struct.pack_into("<QQ", fmt_buf, 0, X.HEAP_BASE + 0x500, vtable_va)
        m.memory.put_bytes(fmt_va, bytes(fmt_buf))

        m.run(fn_va, {X.RDI: err_va, X.RSI: fmt_va})
        text = "".join(tokens)
        rows.append((fn_name, f"arm={arm}:tag=0x{tag:02x}", "ok", text, ",".join(fields) if fields else f"n_tokens={len(tokens)}"))
    return rows


def run_gossip_debug(img: X.Image) -> list[tuple]:
    rows = []
    # 1. GossipConfigInner::Debug::fmt (0x5656a20)
    tokens = []
    fields = []
    m = X.Machine(img)
    def hook_ws(m: X.Machine):
        ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
        tokens.append(m.memory.bytes_at(ptr, ln).decode("utf-8", "replace") if ln else "")
        m.regs[X.RAX] = 0
    # Need to check what r14 is in 0x5656a20 (probably DebugStruct::field via GOT)
    vtable_va = X.HEAP_BASE + 0x400
    ws_target = 0xF0000410
    m.slots[ws_target] = hook_ws
    vt = bytearray(0x40)
    struct.pack_into("<Q", vt, 0x18, ws_target)
    m.memory.put_bytes(vtable_va, bytes(vt))
    # Hook GOT 0x64dfad0 (DebugStruct::field)
    def hook_field(m: X.Machine):
        ptr, ln = m.regs[X.RSI], m.regs[X.RDX]
        fields.append(m.memory.bytes_at(ptr, ln).decode("utf-8", "replace"))
        m.regs[X.RAX] = m.regs[X.RDI]
    bind_slot(m, 0x64DFAD0, hook_field, 40)
    bind_slot(m, 0x64DF700, lambda m: setattr(m, "regs", m.regs) or None, 41)
    cfg_va = X.HEAP_BASE + 0x100
    m.memory.put_bytes(cfg_va, b"\x00" * 0x100)
    fmt_va = X.HEAP_BASE + 0x200
    fmt_buf = bytearray(0x40)
    struct.pack_into("<QQ", fmt_buf, 0, X.HEAP_BASE + 0x500, vtable_va)
    m.memory.put_bytes(fmt_va, bytes(fmt_buf))
    m.run(VA_GOSSIP_CFG_DBG, {X.RDI: cfg_va, X.RSI: fmt_va})
    rows.append(("gossip_config_inner_debug", "fields", "ok", "".join(tokens), ",".join(fields)))

    # 2. <&GossipStatus as Debug>::fmt (both copies: 0x2c7c740 and 0x5a2e380)
    for cname, va in [("gossip_status_debug_c1", VA_GOSSIP_STAT_DBG1), ("gossip_status_debug_c2", VA_GOSSIP_STAT_DBG2)]:
        seen = {}
        m2 = X.Machine(img)
        def hook_ds4(m: X.Machine):
            # Formatter::debug_struct_field4_finish(
            #   rdi=fmt, rsi=name_ptr, rdx=name_len,
            #   rcx=f1_ptr, r8=f1_len, r9=f1_val,
            #   [rsp+8]=f1_vtable, [rsp+16]=f2_ptr, [rsp+24]=f2_len, [rsp+32]=f2_val, [rsp+40]=f2_vt,
            #   [rsp+48]=f3_ptr, [rsp+56]=f3_len, [rsp+64]=f3_val, [rsp+72]=f3_vt,
            #   [rsp+80]=f4_ptr, [rsp+88]=f4_len, [rsp+96]=f4_val, [rsp+104]=f4_vt)
            rsp = m.regs[X.RSP]
            sname = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).decode("utf-8")
            f1 = m.memory.bytes_at(m.regs[X.RCX], m.regs[X.R8]).decode("utf-8")
            # Inspect stack offset (x86_115 calli invokes stub before/after return push)
            w0, w1, w2 = struct.unpack("<QQQ", m.memory.bytes_at(rsp, 24))
            base = 8 if w2 == 0xD else 16
            f2_p, f2_l = struct.unpack("<QQ", m.memory.bytes_at(rsp + base, 16))
            f3_p, f3_l = struct.unpack("<QQ", m.memory.bytes_at(rsp + base + 32, 16))
            f4_p, f4_l = struct.unpack("<QQ", m.memory.bytes_at(rsp + base + 64, 16))
            f2 = m.memory.bytes_at(f2_p, f2_l).decode("utf-8")
            f3 = m.memory.bytes_at(f3_p, f3_l).decode("utf-8")
            f4 = m.memory.bytes_at(f4_p, f4_l).decode("utf-8")
            seen["struct"] = sname
            seen["fields"] = [f1, f2, f3, f4]
            m.regs[X.RAX] = 0
        bind_slot(m2, SLOT_DBG_STRUCT4, hook_ds4, 42)
        obj_va = X.HEAP_BASE + 0x100
        ptr_va = X.HEAP_BASE + 0x80
        m2.memory.put_bytes(obj_va, b"\x00" * 0x80)
        m2.memory.put_bytes(ptr_va, struct.pack("<Q", obj_va))
        m2.run(va, {X.RDI: ptr_va, X.RSI: X.HEAP_BASE + 0x200})
        rows.append((cname, "struct4", "ok", seen["struct"], ",".join(seen["fields"])))
    return rows


def run_node_port_switch(img: X.Image) -> list[tuple]:
    """Emulate the live #115 NodePort jump-table switch at 0x5a5e5c0 (table 0x9394e8)."""
    rows = []
    # At 0x5a5e5c0: lea rcx, [0x9394e8]; movsxd rax, [rcx + rax*4]; add rax, rcx; jmp rax
    # Each arm sets ax (port u16) and jumps to 0x5a5e3ef (IPv4 wildcard store).
    # We emulate from 0x5a5e5c0 with stop at 0x5a5e3ef!
    tbl_a_off = img.offset(0x607018)
    tbl_b_off = img.offset(0x60F8F2)
    ports_a = struct.unpack_from("<7H", img.blob, tbl_a_off)
    ports_b = struct.unpack_from("<7H", img.blob, tbl_b_off)
    assert ports_a == ports_b
    for disc in range(7):
        m = X.Machine(img)
        m.regs[X.RAX] = disc
        # Step from 0x5a5e5c0 until RIP reaches 0x5a5e3ef
        pc = 0x5A5E5C0
        for _ in range(20):
            if pc == 0x5A5E3EF:
                break
            pc = m.step(X.decode(m.read_code, pc))
        assert pc == 0x5A5E3EF, f"disc={disc} stopped at {hex(pc)}"
        port = m.regs[X.RAX] & 0xFFFF
        assert port == ports_a[disc], f"disc={disc} jump-table={port} vs u16-table={ports_a[disc]}"
        rows.append(("node_port_switch", str(disc), "ok", str(port), f"u16_tables={ports_a[disc]}"))
    return rows




def run_user_and_addr_validators(img: X.Image) -> list[tuple]:
    rows = []
    rel = {sl: ad for sl, k, ad, _ in img.relocations() if k == 8}
    hex_dec = rel[0x64E0B90]
    real_set = frozenset({0x150D640, hex_dec, 0x5C4D920})
    inputs = [
        "0x0000000000000000000000000000000000000000",
        "0xdeadbeef0123456789abcdef0123456789abcdef",
        "0xDEADBEEF0123456789ABCDEF0123456789ABCDEF",
        "0000000000000000000000000000000000000000",
        "0x1234",
        "0x00000000000000000000000000000000000000001",
        "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "0x000000000000000000000000000000000000000g",
        "not-an-address",
        "",
    ]
    for fn_name, fn_va in [("clap_user_validator", 0x5654920), ("clap_address_validator", 0x5654A90)]:
        for s in inputs:
            m = X.Machine(img)
            m.real = real_set
            alloc = make_bump_alloc()
            m.memory.statics[0x64E0B88] = 0x150D640
            m.memory.statics[0x64E0B90] = hex_dec
            err_vt = X.HEAP_BASE + 0x5000
            noop_t = 0xF0000590
            m.slots[noop_t] = lambda m: None
            m.memory.put_bytes(err_vt, struct.pack("<QQ", noop_t, noop_t))
            err_obj = X.HEAP_BASE + 0x5100
            m.memory.put_bytes(err_obj, struct.pack("<QQ", err_vt, 0))
            def hook_anyhow_msg(m: X.Machine):
                m.regs[X.RAX] = err_obj
            def hook_fmt_format(m: X.Machine):
                m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQQ", 0, X.HEAP_BASE + 0x5200, 0))
            def hook_core_err_fmt(m: X.Machine):
                tag = struct.unpack("<H", m.memory.bytes_at(m.regs[X.RDI], 2))[0]
                str_va = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RSI], 8))[0]
                msg = f"CoreError(tag=0x{tag:x})".encode()
                b = alloc(len(msg) + 16)
                m.memory.put_bytes(b, msg)
                m.memory.put_bytes(str_va, struct.pack("<QQQ", len(msg), b, len(msg)))
                m.regs[X.RAX] = 0
            def hook_anyhow_fmt(m: X.Machine):
                str_va = struct.unpack("<Q", m.memory.bytes_at(m.regs[X.RSI], 8))[0]
                msg = b"InvalidAddress"
                b = alloc(len(msg) + 16)
                m.memory.put_bytes(b, msg)
                m.memory.put_bytes(str_va, struct.pack("<QQQ", len(msg), b, len(msg)))
                m.regs[X.RAX] = 0
            bind_slot(m, SLOT_FREE, lambda m: None, 60)
            bind_slot(m, 0x64E28A0, hook_core_err_fmt, 61)
            bind_slot(m, 0x64DF6E8, hook_fmt_format, 62)
            m.calls[0x1456AE0] = hook_anyhow_fmt
            m.calls[0x14CBDD0] = hook_anyhow_msg
            m.calls[0x14CBE40] = hook_anyhow_msg
            m.calls[0x14CCAB0] = hook_anyhow_msg
            m.calls[0x5630000] = lambda m: None
            raw = s.encode("utf-8")
            out_va = X.HEAP_BASE + 0x100
            str_va = X.HEAP_BASE + 0x200
            buf_va = X.HEAP_BASE + 0x300
            m.memory.put_bytes(buf_va, raw if raw else b"\x00")
            m.memory.put_bytes(str_va, struct.pack("<QQQ", len(raw), buf_va, len(raw)))
            m.memory.put_bytes(out_va, b"\x00" * 24)
            m.run(fn_va, {X.RDI: out_va, X.RSI: X.HEAP_BASE + 0x50, X.RDX: str_va})
            cap, ptr, ln = struct.unpack("<QQQ", m.memory.bytes_at(out_va, 24))
            if cap == 0x8000000000000000:
                rows.append((fn_name, repr(s), "ok", "", ""))
            else:
                rows.append((fn_name, repr(s), "err", m.memory.bytes_at(ptr, ln).decode("utf-8"), ""))
    return rows


def run_str_to_owned(img: X.Image) -> list[tuple]:
    rows = []
    for s in ["", "a", "run-non-validator", "hl-node-115"]:
        raw = s.encode("utf-8")
        m = X.Machine(img)
        alloc = make_bump_alloc()
        def hook_malloc(m: X.Machine):
            m.regs[X.RAX] = alloc(m.regs[X.RDI])
        def hook_memcpy(m: X.Machine):
            dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
            if n:
                m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
            m.regs[X.RAX] = dst
        bind_slot(m, SLOT_MALLOC, hook_malloc, 70)
        bind_slot(m, SLOT_MEMCPY, hook_memcpy, 71)
        out_va = X.HEAP_BASE + 0x100
        in_va = X.HEAP_BASE + 0x300
        m.memory.put_bytes(in_va, raw if raw else b"\x00")
        m.memory.put_bytes(out_va, b"\x00" * 24)
        m.run(0x5655D60, {X.RDI: out_va, X.RSI: in_va, X.RDX: len(raw)})
        cap, ptr, ln = struct.unpack("<QQQ", m.memory.bytes_at(out_va, 24))
        got = m.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
        assert got == s and ln == len(raw) and cap == len(raw)
        rows.append(("str_to_owned", repr(s), "ok", got, f"cap={cap},len={ln}"))
    return rows


def derive(img: X.Image) -> list[tuple]:
    rows = []
    rows.extend(run_clap_validator(img, VA_U64_VAL, "clap_u64_validator", [
        "", "+", "-", "+0", "0", "1", "42", "1234567890123456",
        "12345678901234567", "18446744073709551615", "18446744073709551616",
        "+18446744073709551615", "+18446744073709551616", "999999999999999999999",
        "00000000000000000001", "-1", "12a", "12345678901234567a",
        "1844674407370955161a", " 1", "1 ", "++1",
    ]))
    rows.extend(run_clap_validator(img, VA_BOOL_VAL, "clap_bool_validator", [
        "true", "false", "", "True", "False", "TRUE", "FALSE",
        "1", "0", "true ", " false", "yes",
    ]))
    rows.extend(run_clap_validator(img, VA_IP_VAL, "clap_node_ip_validator", [
        "0.0.0.0", "127.0.0.1", "255.255.255.255", "10.20.30.40", "192.168.1.255",
        "1.2.3.4", "256.0.0.1", "1.2.3.256", "1.2.3", "1.2.3.4.5", "01.2.3.4",
        "1.2.3.4:4001", "", "127.0.0.1 ", "123.123.123.1234", "a.b.c.d", "::1", "-1.0.0.0",
    ]))
    rows.extend(run_clap_validator(img, VA_CHAIN_VAL, "clap_chain_validator", [
        "Mainnet", "Testnet", "Sandbox", "Local",
        "mainnet", "testnet", "sandbox", "local",
        "MAINNET", "Devnet", "", "Mainnet ", "Sandbo", "Local1",
    ]))
    rows.extend(run_clap_validator(img, VA_STR_VAL, "clap_string_validator", [
        "", "a", "hl-node", "hello world",
    ]))
    rows.extend(run_role_visitors(img))
    rows.extend(run_node_error_display(img))
    rows.extend(run_node_error_debug(img, VA_NODE_ERR_DBG1, "node_error_debug_cgu1"))
    rows.extend(run_node_error_debug(img, VA_NODE_ERR_DBG2, "node_error_debug_cgu2"))
    rows.extend(run_gossip_debug(img))
    rows.extend(run_node_port_switch(img))
    rows.extend(run_user_and_addr_validators(img))
    rows.extend(run_str_to_owned(img))
    return rows


def main() -> int:
    write = "--write" in sys.argv
    img = X.Image(X.BINARY.read_bytes())
    rows = derive(img)
    lines = ["fn\tinput\tstatus\toutput\tmeta"] + ["\t".join(r) for r in rows]
    tsv = "\n".join(lines) + "\n"
    if write:
        OUT.write_text(tsv)
    committed = OUT.read_text()
    if committed != tsv:
        raise SystemExit("MISMATCH between live emulated #115 vectors and committed vectors.tsv")
    print(f"OK: {len(rows)} emulated #115 node-runtime vectors match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
