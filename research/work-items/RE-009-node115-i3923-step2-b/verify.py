"""Static comparison of the checkpoint dispatch and its two exception paths."""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

P = Path("research/work-items/RE-009-node115-i3923-step2-b")
W = Path("work/i3923-step2-b")
sys.path.insert(0, "tools")
from byte_progress import require
from elf_index import unwind_index
from fde_extents import eh_frame_records, uleb

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END = 0x452AAB0, 0x452AEB9
RESET, WORK = 0x5CE9880, 0x457CF60
TLS = -0x1130
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

# Explicit role bindings, conditional on the observed #115 link layout.
# For the three extra unwind references, use the callee of the target wrapper.
BINDINGS = {
    0x1f: (22, "context7CONTEXT", TLS),
    0x46: (2, "eager7destroy", 0x3f110c0),
    0x9f: (9, "Defer4wake", 0x64eab80),
    0x147: (9, "13push_overflow", 0x64e88a8),
    0x1e8: (4, "16push_remote_task", 0x5ce42f0),
    0x22b: (4, "pool14spawn_blocking", 0x37136d0),
    0x31e: (2, "anon.", 0x7c62a0),
    0x333: (2, "anon.", 0x94cd2d),
    0x34b: (9, "panic_already_borrowed", 0x64e12e0),
    0x352: (2, "anon.", 0x7d3e30),
    0x364: (9, "panicking5panic", 0x64df730),
    0x37a: (2, "anon.", 0x7d3def),
    0x398: (2, "Display$GT$3fmt", 0x46dd7f0),
    0x3a4: (2, "anon.", 0x43b857),
    0x3d3: (9, "exit_runtime..Reset", 0x64e61d8),
    0x43b: (4, "_Unwind_Resume", 0x63f0a50),
}
for fields, kind, role, dest in [
    ([0x4f, 0x262, 0x2e2, 0x413], 9, "linux_like8register", 0x64e0510),
    ([0x81, 0x158, 0x2ab], 4, "FnOnce9call_once", 0x5cfc6f0),
    ([0x1a7, 0x373, 0x3c1], 9, "panic_access_error", 0x64e09a8),
    ([0x1b7, 0x2a4], 4, "adapter9operation", WORK),
    ([0x20b, 0x3e8], 4, "worker..Core", 0x4536b90),
    ([0x259, 0x2d9, 0x40a], 2, "eager7destroy", 0x5cdf410),
    ([0x306, 0x433], 4, "Scoped$LT$T$GT$4with", 0x5cfa9d0),
    ([0x339, 0x3b4], 9, "panic_fmt", 0x64df6b8),
    ([0x3db, 0x3f0, 0x441], 9, "panic_in_cleanup", 0x64df4c0),
]:
    for field in fields:
        BINDINGS[field] = kind, role, dest

MESSAGES = {
    0x31e: b"asked to exit when not entered",
    0x352: b"assertion failed: core.park.is_some()",
    0x37a: b"can call blocking only when running on the multi-threaded runtime",
    0x3a4: b"\xc0\x00",  # single-argument Rust format descriptor
}
LOCATIONS = {
    0x1a1: 0x647dc58, 0x226: 0x648f3c8, 0x312: 0x647dcf0, 0x327: 0x64c5bc0,
    0x345: 0x648f3f8, 0x359: 0x648f3e0, 0x36d: 0x64c58d0, 0x3ab: 0x648f2e8,
    0x3bb: 0x64c58d0,
}
for field, dest in LOCATIONS.items():
    BINDINGS[field] = 2, "anon.", dest
GOT = {
    0x64e0510: 0x5ca0d20, 0x64eab80: 0x5cfc2a0, 0x64e88a8: 0x5ce3670,
    0x64e09a8: 0x5c9d1c0, 0x64df6b8: 0x1680e80, 0x64e12e0: 0x1680b70,
    0x64df730: 0x1680e60, 0x64e61d8: 0x5cfeb40, 0x64e61e0: RESET,
    0x64df4c0: 0x1680cab,
}


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def decode(body, va=VA):
    code = {i.address - va: i for i in MD.disasm(body, va)}
    require(sum(i.size for i in code.values()) == len(body), "incomplete decode")
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            require(i.operands[0].imm - va in code or i.operands[0].imm == 0x5cfa9d0,
                    "branch off boundary")
    return code


def reference(i):
    if "rip" in i.op_str:
        return i.address + i.size + i.disp
    if i.operands and i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    return None


def source(folder):
    matches = []
    for path in folder.glob("driver.adapter.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", path.name)
        for symbol in elf.get_section_by_name(".symtab").iter_symbols():
            if symbol.name.startswith("_ZN7adapter10checkpoint17h") and symbol["st_size"]:
                matches.append((elf, symbol))
    (elf, sym), = matches
    text = elf.get_section(sym["st_shndx"])
    raw = text.data()
    require(text.name == ".text." + sym.name and sym["st_value"] == 0 and
            sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == len(raw), "FUNC")
    rela = elf.get_section_by_name(".rela" + text.name)
    require(rela["sh_info"] == sym["st_shndx"], "RELA owner")
    table = elf.get_section(rela["sh_link"])
    fields = []
    for r in rela.iter_relocations():
        off = r["r_offset"]
        kind, role, addr = BINDINGS[off]
        sy = table.get_symbol(r["r_info_sym"])
        name = sy.name or elf.get_section(sy["st_shndx"]).name
        require(role in name and kind == r["r_info_type"] and (not sy["st_value"] or off == 0x3a4) and
                r["r_addend"] == -4 and raw[off:off+4] == bytes(4), (hex(off), name))
        if off in MESSAGES:
            data = elf.get_section(sy["st_shndx"]).data()
            start = sy["st_value"]
            size = sy["st_size"] or len(data)
            require(data[start:start+size] == MESSAGES[off], "wrong compiler literal")
        if off in LOCATIONS and isinstance(sy["st_shndx"], int):
            data = elf.get_section(sy["st_shndx"]).data()
            require(len(data) == 24 and data[:8] == bytes(8), "Location shape")
            if off == 0x3ab:
                # The local adapter closure substitutes for the Foundation source site.
                require(struct.unpack_from("<II", data, 16) == (28, 16), "adapter callsite")
        # Ignore compiler-private symbol suffixes only. Keep all operand bytes.
        label = re.sub(r"\.llvm\.\d+|17h[0-9a-f]{16}E$", "", name.split(".llvm.")[0])
        label = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", label)
        fields.append(dict(offset=off, kind=kind, symbol=label, addend=-4,
                           destination=addr, width=4))
    require([r["offset"] for r in fields] == sorted(BINDINGS), "missing field")
    return raw, fields, elf.get_section_by_name(".gcc_except_table." + sym.name).data(), compiler_frames(elf, sym.name)


def compiler_frames(elf, symbol):
    eh = elf.get_section_by_name(".eh_frame").data()
    rela = elf.get_section_by_name(".rela.eh_frame")
    table = elf.get_section(rela["sh_link"])
    refs = {}
    for row in rela.iter_relocations():
        sy = table.get_symbol(row["r_info_sym"])
        label = sy.name or elf.get_section(sy["st_shndx"]).name
        refs[row["r_offset"]] = (row["r_info_type"], row["r_addend"], label)
    (pos,) = [at-8 for at, r in refs.items() if r == (2, 0, ".text."+symbol)]
    cie = pos+4 - struct.unpack_from("<I", eh, pos+4)[0]
    require(refs[pos+17] == (2, 0, ".gcc_except_table."+symbol) and
            refs[cie+19] == (2, 0, "DW.ref.rust_eh_personality"), "CFI relocations")
    return eh[pos:pos+80], eh[cie:cie+32]


def stack_rules(buf, code, size):
    require(len(buf) == 80 and struct.unpack_from("<I", buf)[0] == 76 and
            struct.unpack_from("<IB", buf, 12) == (size, 4), "FDE length")
    # This pair uses only compact advances, advance_loc2, offset and def_cfa_offset.
    cur, pc, saved, states = 21, 0, {}, {}
    while cur < len(buf):
        op = buf[cur]
        cur += 1
        if op >> 6 == 1:
            pc += op & 63
        elif op == 3:
            pc += struct.unpack_from("<H", buf, cur)[0]
            cur += 2
        elif op == 14:
            value, cur = uleb(buf, cur, len(buf))
            require(pc in code and pc not in states, "CFA change off boundary")
            states[pc] = value
        elif op >> 6 == 2:
            factor, cur = uleb(buf, cur, len(buf))
            require(pc == 14, "unexpected save point")
            saved[op & 63] = -8 * factor
        else:
            raise ValueError("unexpected CFI opcode")
    require(saved == {3: -56, 12: -48, 13: -40, 14: -32, 15: -24, 6: -16},
            "callee-saved register rule")
    expected = {}
    depth = 8
    for pos, i in code.items():
        if i.mnemonic == "push":
            depth += 8
        elif i.mnemonic == "pop":
            depth -= 8
        elif text(i) == "sub rsp, 0x38":
            depth += 56
        elif text(i) == "add rsp, 0x38":
            depth -= 56
        elif i.mnemonic == "ret":
            require(depth == 8, "return CFA")
            depth = 112  # following blocks are still inside the frame
        else:
            continue
        expected[pos+i.size] = depth
    require(states == expected, "wrong CFA progression")
    return {hex(at): n for at, n in states.items()}


def frames_check(data, original, read, src, tgt):
    fde, cie = data
    native = read(original["fde"], 80)
    native_cie = read(original["cie"], 32)
    require(cie[:19] == native_cie[:19] and cie[23:] == native_cie[23:] and
            cie[19:23] == bytes(4) and fde[8:12] == fde[17:21] == bytes(4), "CIE or placeholders")
    require(fde[21:55] == native[21:55] and fde[57:] == native[57:] and
            fde[54] == 3, "different stack program")
    checks = dict(compiler=stack_rules(fde, src, 1093), target=stack_rules(native, tgt, 1033),
                  compiler_fde=fde.hex(), target_fde=native.hex(),
                  compiler_cie=cie.hex(), target_cie=native_cie.hex())
    checks["control"] = reject(lambda: stack_rules(flip(native, 55), tgt, 1033), "CFA advance")
    return checks


def place(raw, fields):
    result = bytearray(raw)
    for r in fields:
        at = r["offset"]
        value = r["destination"] + r["addend"] - VA - at
        if r["kind"] == 22:
            # IE -> LE mov through the same extended register, no target bytes used.
            rex, op, modrm = raw[at-3:at]
            require((rex, op, modrm & 0xc7) == (0x4c, 0x8b, 5), "unexpected TLS load")
            result[at-3:at] = bytes([0x49, 0xc7, 0xc0 | ((modrm >> 3) & 7)])
            value = r["destination"]
        struct.pack_into("<i", result, at, value)
    return bytes(result)


def readback(body, fields):
    code = decode(body)
    for r in fields:
        off = r["offset"]
        i, = [i for pos, i in code.items() if pos <= off < pos + i.size]
        value = reference(i)
        if r["kind"] == 22:
            require(i.mnemonic == "mov" and i.reg_name(i.operands[0].reg) == "r13", "TLS")
            value = i.operands[1].imm
        require(i.address + i.size == VA + off + 4 and value == BINDINGS[off][2],
                f"binding {off:#x}")
    return code


def text(i):
    return (i.mnemonic + " " + i.op_str).strip()


def graph(src, tgt):
    # Compare the normal dispatch, including both calls and all internal branches.
    # Handle the few differently scheduled instructions explicitly.
    require(len(src) == 248 and len(tgt) == 231, "instruction extent")
    require(text(src[0x194]) == text(src[0x27c]) == "lea r12, [rsp + 1]" and
            text(src[0x302]) == "mov rdx, r12" and text(tgt[0x2f7]) == "lea rdx, [rsp + 1]",
            "budget pointer")
    for pos, ins in src.items():
        if 0x27c < pos < 0x302:
            require(not {"r12", "rsp"}.intersection(ins.reg_name(r) for r in ins.regs_access()[1])
                    or ins.mnemonic == "call", "clobbered budget address")
    a = [n for n in src if n < 0x368 and n not in (0x194, 0x27c, 0x302)]
    b = [n for n in tgt if n < 0x366 and n != 0x2f7]
    pairs = dict(zip(a, b, strict=True))
    # Distinct cold destinations and a shared trap.
    edges = {**pairs, 0x36a: 0x368, 0x377: 0x375, 0x3b8: 0x3b6, 0x3c5: 0x366}
    renamed = {"rbx": "r14", "r14": "rbx", "r13": "r12", "r12": "r13"}
    branches = {}
    for x, y in pairs.items():
        l, r = src[x], tgt[y]
        require(l.mnemonic == r.mnemonic, hex(x))
        if l.group(cs.CS_GRP_JUMP):
            dest = reference(l) - VA
            require(edges[dest] == reference(r) - VA, "branch " + hex(x))
            branches[hex(x)] = [hex(dest), hex(y), hex(edges[dest])]
        elif "rip" in l.op_str or (l.mnemonic == "call" and reference(l) is not None):
            require(reference(l) == reference(r) and
                    l.op_str.split("[rip")[0] == r.op_str.split("[rip")[0], "operand " + hex(x))
        else:
            op = l.op_str
            if l.mnemonic not in ("push", "pop"):
                op = re.sub(r"\b(rbx|r14|r12|r13)\b", lambda m: renamed[m[0]], op)
            require(op == r.op_str, (hex(x), op, r.op_str))
    require(reference(src[0x368]) == VA + 0x3c5 and
            src[0x3c5].mnemonic == tgt[0x366].mnemonic == "ud2", "error exit")
    # The target shares the no-context panic call. Both LEAs point to the same site.
    for c, first, last in [(src, 0x36a, 0x3b8), (tgt, 0x368, 0x3b6)]:
        require(reference(c[first]) == reference(c[last]) == 0x64c58d0 and
                reference(c[first+7]) == 0x64e09a8, "TLS panic")
    require(reference(src[0x3bf]) == 0x64e09a8 and reference(tgt[0x3bd]) == VA + 0x1a0
            and reference(tgt[0x1a0]) == 0x64e09a8, "shared TLS error")
    for c, start in [(src, 0x377), (tgt, 0x375)]:
        seq = [i for p, i in c.items() if start <= p <= start + 0x3b]
        require([reference(i) for i in seq if reference(i) is not None] ==
                [0x7d3def, 0x46dd7f0, 0x43b857, 0x648f2e8, 0x64df6b8] and
                text(seq[2]) == "mov qword ptr [rsp + 0x28], 0x41", "runtime refusal")
    return dict(paired_instructions=len(pairs), branch_targets=branches)


def sites(data, code):
    require(data[:2] == b"\xff\x9b", "LSDA header")
    delta, pos = uleb(data, 2, len(data))
    require(pos + delta == len(data)-4 and data[pos] == 1, "LSDA size")
    size, pos = uleb(data, pos+1, len(data))
    end = pos + size
    rows = []
    while pos < end:
        start, pos = uleb(data, pos, end)
        count, pos = uleb(data, pos, end)
        pad, pos = uleb(data, pos, end)
        action, pos = uleb(data, pos, end)
        require(start in code and start+count in [*code, max(code)+code[max(code)].size]
                and pad in code and action in (0, 1), "LSDA boundary")
        rows.append((start, start+count, pad, action))
    return rows


def unwind(src, tgt, a, b, reset):
    sa, sb = sites(a, src), sites(b, tgt)
    require((len(sa), len(sb)) == (19, 18), "LSDA row count")
    # Decode actions at the actual calls, including both routes to panic_access_error.
    def landing(rows, call):
        pad, = [pad for lo, hi, pad, action in rows if lo <= call < hi and action == 0]
        return pad

    for rows, direct, entered, error, pad, common in [
        (sa, 0x1b6, 0x2a3, 0x3bf, 0x3c9, 0x3f4),
        (sb, 0x1b1, 0x29f, 0x1a0, 0x3c4, 0x3ef),
    ]:
        require(landing(rows, direct) == 0 and landing(rows, entered) == pad and
                landing(rows, error) == common, "wrong cleanup action")
    require(landing(sa, 0x1a5) == 0x3f4, "first TLS error")
    for c, pad, slot, branch, resume, reg in [
        (src, 0x3c9, 0x3d1, 0x3d7, 0x43a, "r14"),
        (tgt, 0x3c4, 0x3cc, 0x3d2, 0x3fe, "rbx"),
    ]:
        require(text(c[pad]) == f"mov {reg}, rax" and
                text(c[pad+3]) == "lea rdi, [rsp + 0x20]" and
                reference(c[slot]) == 0x64e61d8 and reference(c[branch]) == VA+branch+0x20
                and reference(c[resume]) == 0x63f0a50, "runtime reset order")
    require(text(tgt[0x3f2]) == "mov rdi, rsp" and reference(tgt[0x3f5]) == 0x64e61e0,
            "worker reset")
    # Compare TLS gates in the inlined source cleanup to the outlined target.
    for code, pos, reg, one, two, gate, restored, done, base in [
        (src, 0x3f7, "r13", 0x400, 0x405, 0x41d, 0x425, 0x437, VA),
        (reset, 0x18, "r14", 0x21, 0x26, 0x44, 0x52, 0x4c, RESET),
    ]:
        require(code[pos].mnemonic == "movzx" and f"fs:[{reg} + 0x48]" in code[pos].op_str and
                code[one].mnemonic == code[two].mnemonic == "je" and
                reference(code[one]) == base+gate and reference(code[two]) == base+done and
                text(code[gate]) == f"cmp byte ptr fs:[{reg} + 0x46], 2", "nested reset gate")
        reg32 = "eax" if code is src else "ecx"
        require(text(code[one-3]) == f"cmp {reg32}, 1" and
                text(code[two-3]) == f"cmp {reg32}, 2", "TLS state tags")
        jump = code[gate+code[gate].size]
        require((jump.mnemonic, reference(jump)-base) ==
                (("je", done) if code is src else ("jne", restored)), "reset skip polarity")
    require(reference(src[0x432]) == reference(reset[0x65]) == 0x5cfa9d0 and
            reference(src[0x411]) == reference(reset[0x35]) == 0x64e0510 and
            reference(src[0x407]) == reference(reset[0x28]) == 0x5cdf410, "worker cleanup targets")
    return dict(compiler=sa, target=sb, compiler_raw=a.hex(), target_raw=b.hex())


def reject(operation, reason):
    try:
        operation()
    except (ValueError, KeyError):
        return reason
    raise ValueError("control accepted " + reason)


def flip(data, pos):
    bad = bytearray(data)
    bad[pos] ^= 1
    return bytes(bad)


def controls(placed, fields, tgt, a, b, reset):
    src = readback(placed, fields)
    result = []
    for off, reason in [(0x16, "mode arm"), (0x170, "current thread refusal"),
                        (0x120, "queue capacity"), (0x1b3, "direct input"),
                        (0x292, "suspended state"), (0x2a0, "entered input"),
                        (0x2be, "runtime restoration")]:
        i = src[off]
        pos = off + (1 if i.mnemonic.startswith("j") and i.size == 6 else
                     0 if i.mnemonic.startswith("j") else i.size-1)
        result.append(reject(lambda: graph(decode(flip(placed, pos)), tgt), reason))
    swapped = bytearray(placed)
    for off, dest in [(0x1b7, 0x37136d0), (0x22b, WORK)]:
        struct.pack_into("<i", swapped, off, dest - VA - off - 4)
    result.append(reject(lambda: graph(decode(swapped), tgt), "digest / scheduler swap"))
    # A one-byte condition reversal in the target must also fail the graph
    # comparison independently of the full-file digest.
    target = b"".join(i.bytes for i in tgt.values())
    result.append(reject(lambda: graph(src, decode(flip(target, 0x170))), "native refusal arm"))
    result.append(reject(lambda: graph(src, decode(flip(target, 0x29e))), "native capture input"))
    for r in fields:
        reject(lambda: readback(flip(placed, r["offset"]), fields), "binding")
    for variant in (placed[:-1], placed + b"\x90"):
        reject(lambda: graph(decode(variant), tgt), "extent")
    # Shift the entered call's landing pad by one byte and then to a valid
    # instruction boundary, which must still fail the cleanup-order check.
    site = b.index(b"\x99\x05\x0b\xc4\x07") + 3
    for delta in (1, 3):
        bad = bytearray(b)
        bad[site] += delta
        result.append(reject(lambda: unwind(src, tgt, a, bad, reset), f"landing pad +{delta}"))
    return dict(rejected=result, field_mutations=len(fields), extent_mutations=2)


def evidence():
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(blob) == SHA, "wrong node")
    sections, index = unwind_index(blob)
    selected = {VA, RESET, 0x5a07ec0, 0x5a08720, WORK}
    starts = {x["start"]: x["fde"] for x in index if x["start"] in selected}
    del index
    frames = [x for x in eh_frame_records(blob, sections)[1] if x["start"] in selected]
    require(len(frames) == len(selected) and {x["start"]: x["fde"] for x in frames} == starts,
            "indexed FDEs")
    frames = {x["start"]: x for x in frames}
    require(frames[VA]["end"] == END and frames[RESET]["end"] == RESET+106 and
            frames[WORK]["end"] == 0x457d46f, "extent mismatch in original")
    elf = ELFFile(io.BytesIO(blob))

    def read(va, n):
        start, = elf.address_offsets(va, n)
        return blob[start:start+n]

    def body(va):
        return read(va, frames[va]["end"]-va)

    target = body(VA)
    tgt = decode(target)
    nested = decode(body(RESET), RESET)
    require(reference(tgt[0x1b1]) == reference(tgt[0x29f]) == WORK, "operation pair")
    callers = {}
    for start, site in [(0x5a07ec0, 0x5a080b9), (0x5a08720, 0x5a08919)]:
        ins = decode(body(start), start)
        pos = site - start
        require(len(ins) == 434 and text(ins[pos-5]) == "mov edx, 1" and
                text(ins[pos-8]) == "mov rsi, rsp" and ins[pos].mnemonic == "call" and
                reference(ins[pos]) == VA, "selector call")
        callers[hex(site)] = dict(start=start, sha256=sha(body(start)),
                                  setup=read(site-0x42, 0x47).hex())

    slots = {}
    for at, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if at in GOT or at in LOCATIONS.values():
            require(info == 8 and at not in slots, "RELATIVE")
            slots[at] = value
    require(all(slots[k] == v for k, v in GOT.items()), "GOT")
    locations = {}
    for addr in sorted(set(LOCATIONS.values())):
        length, line, col = struct.unpack("<QII", read(addr+8, 16))
        name = read(slots[addr], length).decode().split("z_vendor/")[-1]
        if "/library/" in name:
            name = "library/" + name.split("/library/")[-1]
        locations[hex(addr)] = [name, line, col]
    for off, message in MESSAGES.items():
        require(read(BINDINGS[off][2], len(message)) == message, "target message")
    require(locations["0x648f2e8"] == ["base/src/u.rs", 531, 9] and
            locations["0x648f3c8"] == ["tokio/src/runtime/scheduler/multi_thread/worker.rs", 489, 9],
            "Tokio path")
    plt = decode(read(0x63f0a50, 6), 0x63f0a50)[0]
    require(reference(plt) == 0x64ee178, "resume slot")
    rel = elf.get_section_by_name(".rela.plt")
    entry, = [r for r in rel.iter_relocations() if r["r_offset"] == 0x64ee178]
    require(entry["r_info_type"] == 7 and elf.get_section(rel["sh_link"]).get_symbol(
        entry["r_info_sym"]).name == "_Unwind_Resume", "resume import")

    raw, fields, a, cfi = source(W/"first")
    require(source(W/"second") == (raw, fields, a, cfi), "non-repeating builds")
    require(len(raw) == 1093 and len(target) == 1033, "unexpected comparison extent")
    placed = place(raw, fields)
    src = readback(placed, fields)
    b = read(frames[VA]["lsda"], 116)
    result = graph(src, tgt)
    metadata = unwind(src, tgt, a, b, nested)
    cfa = frames_check(cfi, frames[VA], read, src, tgt)
    negative = controls(placed, fields, tgt, a, b, nested)
    print("capstone", cs.__version__, "pyelftools", elftools.__version__)
    print("SHA-256", SHA, "two compiler sections, RELA roles and LSDAs agree")
    print("selectors", *callers, "mode 1 to", hex(VA), "operation", hex(WORK))
    print("raw", len(raw), sha(raw), "placed", len(placed), sha(placed))
    print("target", len(target), sha(target), "extent mismatch both times, zero aligned credit")
    print("placed/read back", len(fields), dict(Counter(x["kind"] for x in fields)))
    print("paired instructions", result["paired_instructions"], "branch pairs",
          len(result["branch_targets"]), "LSDA entries", len(metadata["compiler"]), len(metadata["target"]))
    print("CFA states checked", len(cfa["compiler"]), len(cfa["target"]), "rejected", cfa["control"])
    print("controls", negative)
    record = dict(target_sha256=SHA, fdes={hex(k): v for k, v in frames.items()}, callers=callers,
                  raw_sha256=sha(raw), placed_sha256=sha(placed), target_body_sha256=sha(target),
                  raw_equal=False, placed_equal=False, aligned_bytes=None, relocations=fields,
                  got={hex(k): hex(v) for k, v in GOT.items()}, locations=locations,
                  target_hex=target.hex(), reset_hex=body(RESET).hex(), placement_hex=placed.hex(),
                  graph=result, exception_tables=metadata, stack=cfa, controls=negative)
    candidate = dict(id="node115-i3923-checkpoint-blocking-452aab0", component="abci",
                     target="node115", label="Linked checkpoint run_maybe_blocking (0x452aab0)",
                     start=VA, end=END, target_body_sha256=sha(target),
                     comparison_mode="extent-mismatch",
                     boundary_basis="Indexed FDE, decoded CFG and LSDA vs whole ET_REL STT_FUNC",
                     source_kind="Rust 1.95.0 ThinLTO checkpoint adapter with Tokio 1.53.1",
                     evidence=str(P/"records.json"),
                     source=dict(path=str(P/"compiler.bin"), encoding="binary", offset=0,
                                 length=len(raw), body_sha256=sha(raw)))
    return {"compiler.bin": raw, "records.json": encode(record),
            "candidate.json": encode(dict(schema_version=1, windows=[candidate]))}


def survey():
    # Optional current-tree check. Ordinary replay has no registry dependency.
    seen, overlaps = set(), []
    total = 0

    def visit(path):
        nonlocal total
        require(path not in seen, "repeated shard")
        seen.add(path)
        data = json.loads(Path(path).read_bytes())
        for row in data["windows"]:
            total += 1
            if row.get("target") == "node115" and row["start"] < END and row["end"] > VA:
                overlaps.append([path, row["id"]])
        for shard in data.get("shards", []):
            visit(shard)
    visit("research/byte-windows.json")
    print("live registry files", len(seen), "windows", total, "intersections", overlaps)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--survey", action="store_true")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()
    if args.survey:
        survey()
    else:
        for name, data in evidence().items():
            if args.emit:
                (W/name).write_bytes(data)
            else:
                require((P/name).read_bytes() == data, name)
        print("emitted to scratch" if args.emit else "packet reproduces")
