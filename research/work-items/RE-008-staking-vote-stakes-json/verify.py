"""Node #115. Diagnostic instruction correspondence for unequal complete extents."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent
profile = runpy.run_path("research/work-items/RE-008-staking-buffered-profile/verify.py")
state, visitors, sha = (profile[k] for k in ("state", "visitors", "sha"))
START, END, PARENT = 0x1f9ad20, 0x1f9ba38, 0x1f83eb0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def boundaries(src, dst, refs):
    left, right = list(MD.disasm(src, 0)), list(MD.disasm(dst, 0))
    assert len(left) == len(right) == 699
    assert sum(i.size for i in left) == len(src) == 3386
    assert sum(i.size for i in right) == len(dst) == 3352
    pairs = list(zip(left, right))
    pcs = {x.address: y.address for x, y in pairs}
    pcs[len(src)] = len(dst)
    edges, branches, slots, widths, frames = {}, [], [], [], []
    for x, y in pairs:
        a, b = x.address, y.address
        assert x.mnemonic == y.mnemonic
        if x.size != y.size:
            widths.append([a, b, x.bytes.hex(), y.bytes.hex()])
        field = a+x.size-4
        if x.size >= 5 and field in refs:
            assert x.bytes[-4:] == bytes(4) and x.bytes[:-4] == y.bytes[:-4]
            edges[field] = b+y.size-4
        elif x.group(cs.CS_GRP_JUMP):
            assert pcs[x.operands[0].imm] == y.operands[0].imm
            if a == 0x1c8:
                assert (x.bytes[:2], y.bytes[:1]) == (b"\x0f\x84", b"\x74")
            else:
                assert x.bytes[:-x.imm_size] == y.bytes[:-y.imm_size]
            branches.append([a, x.operands[0].imm, b, y.operands[0].imm])
        elif a in (0xa, 0x7b0):
            assert x.bytes[:-4] == y.bytes[:-4]
            assert (x.op_str, y.op_str) == ("rsp, 0x138", "rsp, 0x128")
            frames.append([a, b])
        elif a == 0x216:
            assert x.mnemonic == "nop" and (x.size, y.size) == (10, 1)
        elif x.bytes != y.bytes:
            assert x.disp != y.disp and x.disp_offset == y.disp_offset
            assert "rsp" in x.op_str and x.op_str.replace(hex(x.disp), hex(y.disp), 1) == y.op_str
            if b in (0x9ac, 0x9b8, 0xb6e, 0xb7a):
                assert (x.disp, y.disp) == (0x68, 0x30)
            elif y.disp in (0x60, 0x68):
                assert x.disp == y.disp+8
            else:
                assert 0x77 <= y.disp <= 0x120 and x.disp == y.disp+16
            slots.append([a, b, x.disp, y.disp])
    assert set(edges) == refs and len(edges) == 79
    assert len(frames) == 2 and len(widths) == 9
    return pcs, edges, dict(branches=branches, slots=slots, widths=widths, frame_changes=frames)


def call_sites(blob):
    assert len(blob) == 228 and blob[:7] == bytes.fromhex("ff9bdc0101d401")
    pos = 7

    def uleb():
        nonlocal pos
        n = 0
        for shift in range(0, 35, 7):
            byte = blob[pos]
            pos += 1
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("invalid LSDA integer")

    rows = []
    while pos < 219:
        start, width, pad, action = (uleb() for _ in range(4))
        rows.append([start, start+width, pad, action])
    assert pos == 219
    return rows


def frame(t, obj, sec, fde, pcs):
    eh, = [j for j, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    field, = [x for x, (k, sym, d) in obj.relocs[eh].items()
              if k == 2 and sym["st_shndx"] == sec and d == 0]
    raw = obj.bytes(eh)
    source = raw[field-8:field+76]
    target = t.read(fde, 84)
    assert source[:4] == target[:4] == struct.pack("<I", 80)
    assert source[12:17] == struct.pack("<IB", 3386, 4)
    assert fde+4-int.from_bytes(target[4:8], "little") == 0x103d604
    left, right = source[21:], target[21:]
    assert left[:20] == right[:20] and left[22:35] == right[22:35]
    assert left[37:59] == right[37:59] and left[61:] == right[61:]
    assert left[20:22] == left[59:61] == bytes.fromhex("f002")
    assert right[20:22] == right[59:61] == bytes.fromhex("e002")
    # DW_CFA_advance_loc2 after six pushes and the seven-byte sub.
    assert left[34] == right[34] == 3
    ends = [17+struct.unpack_from("<H", b, 35)[0] for b in (left, right)]
    assert pcs[ends[0]] == ends[1] == 0x79b
    return dict(compiled=left.hex(), captured=right.hex(), after_stack_restore=ends)


def unwind(t, obj, name, sec, pcs):
    hdr = t.sec[".eh_frame_hdr"][0]
    pc, off = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(START), 8))
    fde = hdr+off
    assert hdr+pc == START == visitors.rel(t, fde+8)-4
    assert t.read(fde+12, 5) == struct.pack("<IB", END-START, 4)
    va = visitors.rel(t, fde+17)-4
    section, = [j for j, s in enumerate(obj.sections) if s.name == ".gcc_except_table."+name]
    src, dst = obj.bytes(section), t.read(va, 228)
    rows = call_sites(src)
    translated = [[pcs[x], pcs[y], pcs[p] if p else 0, k] for x, y, p, k in rows]
    assert src != dst and src[219:] == dst[219:] and translated == call_sites(dst)
    assert translated != call_sites(dst[:8]+bytes([dst[8]^1])+dst[9:])
    return dict(cfi=frame(t, obj, sec, fde, pcs), fde=hex(fde), lsda=hex(va), compiled=src.hex(), captured=dst.hex(), sites=len(rows))


def run(t, path):
    _, funcs, _ = profile["load"](path)

    def select(record):
        pair, = [v for n, v in funcs.items() if all(k in n for k in
                 ("serde_json", "7StrRead", "deserialize_struct", "5votes", record))]
        return pair

    obj, (name, src, fields, sec, pos) = select("12L1VoteStakes")
    _, fn = select("13ActionTracker")
    assert pos == 0 and t.fde[START] == END and t.fde[PARENT] == PARENT+6241
    assert t.read(END, 1) == b"\xcc" and START+1 not in t.fde
    parent = profile["helper"](t, PARENT, fn)
    assert parent["qualified"]
    sites = [PARENT+x-1 for x, k, s, d in fn[2] if s.name == name and k == 4 and d == -4]
    assert sites == [0x1f8430b, 0x1f849a9]
    calls = {hex(a): t.read(a, 5).hex() for a in sites}
    assert all(t.read(a, 1) == b"\xe8" and visitors.rel(t, a+1) == START for a in sites)
    dst = t.read(START, END-START)
    refs = {x for x, *_ in fields}
    pcs, edges, detail = boundaries(src, dst, refs)
    for offset in (0, 0x1c8, 0x10e, 0x1c9):
        bad = bytearray(src)
        bad[offset] ^= 1
        try:
            boundaries(bytes(bad), dst, refs)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(offset)
    rows, symbols, helpers = [], {}, {}
    for x, k, s, d in fields:
        assert d == -4 and k in (2, 4, 9)
        label = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        y = edges[x]
        dst_va = visitors.rel(t, START+y)
        assert symbols.setdefault(label, dst_va) == dst_va
        entry = dict(source_field=x, target_field=y, kind=k, addend=d,
                     symbol=label, destination=hex(dst_va))
        if k == 9:
            entry.update(pointee=hex(t.rel[dst_va]))
        if label in funcs and dst_va in t.fde:
            helpers[hex(dst_va)] = profile["helper"](t, dst_va, funcs[label][1])
        rows.append(entry)
    for target, role in [(0x1e24050, "deserialize_f64"), (0x2d6d570, "5L1Map"),
                         (0x2cf1300, "invalid_length")]:
        group = [r for r in rows if r["destination"] == hex(target)]
        assert len(group) == 2 and all(role in w["symbol"] for w in group)
    assert {k for k, h in helpers.items() if not h["qualified"]} == {"0x1d75420", "0x2d6d570", "0x2474d20"}
    assert t.read(0x1f9b5b1, 5) == bytes.fromhex("bf01000000")
    assert t.read(0x1f9b68b, 2) == bytes.fromhex("31ff")
    assert visitors.rel(t, 0x1f9b5a6) == visitors.rel(t, 0x1f9b680) == 0x6422088
    literal = b"struct L1VoteStakes with 2 elements"
    assert t.read(t.rel[0x6422088], len(literal)) == literal
    assert t.read(0x6422090, 8) == struct.pack("<Q", len(literal))
    assert t.read(0x5d3f42, 6) == b"vasqsf" and t.rel[0x6427110+24] == 0x2d4a1e0
    assert t.read(0x1f9aeb3, 4) == bytes.fromhex("4883fa03")
    assert t.read(0x1f9aebc, 6)[2:4]+t.read(0x1f9aec8, 1) == b"vas"
    assert t.read(0x1f9aed5, 6)[2:4]+t.read(0x1f9aee1, 1) == b"qsf"
    return dict(start=START, end=END, target_body_sha256=sha(dst), source_body_sha256=sha(src),
                symbol=name, caller=parent, calls=calls, operands=rows, helpers=helpers,
                diagnostic=detail, unwind=unwind(t, obj, name, sec, pcs)), src


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    p = argparse.ArgumentParser()
    p.add_argument("builds", nargs=2, type=Path)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    t = state.Target()
    row, body = run(t, args.builds[0])
    assert (row, body) == run(t, args.builds[1])
    doc = dict(target_sha256=state.SHA, records=[row])
    print("node #115 Linux x86-64", state.SHA)
    for filename, content in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, sha(content))
    print("0x1f9ad20 target 3352 source 3386 extent mismatch, 699 instructions, 79 object fields")
    print({k: len(v) for k, v in row["diagnostic"].items()})
    print("LSDA rows", row["unwind"]["sites"], "direct helpers", len(row["helpers"]), "misses 3")
    print("Both builds agree. Branch, slot, opcode and LSDA controls passed.")
