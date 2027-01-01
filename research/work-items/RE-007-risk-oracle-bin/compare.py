"""Static comparison for the ReferenceOracle byte-sequence visitor on #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

HERE = Path(__file__).resolve().parent
VA = 0x483CDF0
DEST = (
    0x6499d58, 0x64978f8, 0x47d2d20, 0x588fd70, 0x58965e0,
    0x649ab38, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290,
    *((0x6499d58, 0x64978f8, 0x47d2d20) * 2),
    0x64df4a0, 0x51df460, 0x5247c20, 0x585d220, 0x64df4a0,
    *((0x649cef8, 0x64df520) * 3),
    0x64df4a0, 0x63f0a50, 0x487d200, 0x486d6f0, 0x63f0a50, 0x64df4c0,
)


def instructions(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, 0))
    need(sum(i.size for i in ins) == len(body), "decode")
    return ins


def pair(source, target, rel):
    src, dst = instructions(source), instructions(target)
    # Order the two groups of independent loads and stores as in the build.
    # Keep every original byte in the comparison metrics.
    extra = dst.pop(38)
    need(extra.address == 141 and extra.bytes.hex() == "48898424a0000000", "spill")
    dst[37:42] = [dst[i] for i in (38, 40, 37, 41, 39)]
    dst[67:70] = [dst[i] for i in (68, 69, 67)]
    pairs = list(zip(src, dst, strict=True))
    mapping = {s.address: t.address for s, t in pairs}
    rows = []
    stack = []
    branches = []
    for s, t in pairs:
        need((s.mnemonic == t.mnemonic and s.size == t.size) or
             (s.mnemonic, t.mnemonic, s.size, t.size) == ("nop", "nop", 12, 4), "instruction")
        if s.mnemonic == "nop":
            continue
        if s.group(cs.CS_GRP_JUMP):
            need(s.bytes[:s.imm_offset] == t.bytes[:t.imm_offset], "branch opcode")
            need(mapping[s.operands[0].imm] == t.operands[0].imm, "branch")
            branches.append((s.address, s.operands[0].imm, t.address, t.operands[0].imm))
        elif s.mnemonic == "call" or "rip" in s.op_str:
            k = len(rows)
            row = rel[k]
            need(row["width"] == 4 and row["addend"] == -4 and row["kind"] in (2, 4, 9)
                 and row["offset"] == s.address+s.size-4 and s.bytes[-4:] == bytes(4)
                 and s.bytes[:-4] == t.bytes[:-4], "relocation")
            off = t.address+t.size-4
            dest = VA + off + 4 + struct.unpack_from("<i", target, off)[0]
            need(dest == DEST[k], "destination")
            rows.append(dict(**row, target_offset=off, destination=hex(dest)))
        elif s.bytes != t.bytes:
            if s.mnemonic in ("sub", "add") and s.op_str == "rsp, 0x118":
                need(t.op_str == "rsp, 0x128", "frame size")
                continue
            need("rsp" in s.op_str and "rsp" in t.op_str and s.disp_size == t.disp_size == 4
                 and s.disp_offset == t.disp_offset
                 and s.bytes[:s.disp_offset] == t.bytes[:t.disp_offset]
                 and s.bytes[s.disp_offset+4:] == t.bytes[t.disp_offset+4:]
                 and (s.disp, t.disp) in (
                    {(0x88, 0xb8)} | {(i, i+0x30) for i in range(0x90, 0xd0, 8)}
                    | {(i, i-0x40) for i in range(0xd0, 0xf0, 8)}
                    | {(i, i+0x10) for i in range(0xf0, 0x110, 8)}),
                 f"stack operand {s.address:x} {s.op_str} {t.op_str}")
            stack.append((s.address, s.disp, t.address, t.disp))
    need(len(rows) == len(rel) == len(DEST), "relocation count")
    return rows, branches, stack


def data(t):
    sec = t.secs[".rela.dyn"]
    links = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for ptr, dest in [(0x6499d58, 0x9115da), (0x649cef8, 0x4366e1), (0x64dfed0, 0x5c4f380),
                      (0x64df4a0, 0x635de30), (0x64df520, 0x1681da0), (0x64df4c0, 0x1680cab)]:
        need(links[ptr] == dest, "RELATIVE")
        print("RELATIVE", hex(ptr), hex(dest))
    for ptr, size, align, func in [(0x64978f8, 16, 8, 0x5c4f180), (0x649ab38, 0, 1, 0x4d9bf80),
                                   (0x64b1b90, 0, 1, 0x5941c70), (0x64b1550, 0, 1, 0x5941c70)]:
        need(elf.rodata(t, ptr, 24) == struct.pack("<QQQ", 0, size, align)
             and links[ptr+24] == func, "vtable")
        print("vtable", hex(ptr), size, align, hex(func))
    for va, literal in [(0x9115da, b"struct ReferenceOracle with 4 elements"),
                        (0x7c8753, b"struct ReferenceOracleConfigs"),
                        (0x9385cf, b"a map or a sequence of tuples"),
                        (0x6499d60, struct.pack("<Q", 38)),
                        (0x649cf00, struct.pack("<QII", 64, 1096, 17))]:
        need(elf.rodata(t, va, len(literal)) == literal, "literal")
        print(hex(va), literal)
    need(elf.rodata(t, 0x4366e1, 64).endswith(b"serde_core/src/de/value.rs"), "location")
    for va, dest in [(0x4d9bf80, 0x7c8753), (0x5941c70, 0x9385cf)]:
        raw = t.read(va, t.fde_extent(va))
        need(len(raw) == 25 and va + 18 + struct.unpack_from("<i", raw, 14)[0] == dest,
             "expectation method")
        print("method", hex(va), raw.hex())


def unwind(node, a, b, sym):
    src, dst = frame(a, sym), node.frame(VA)
    need(src == frame(b, sym), "second build frame")
    for k in ("range", "cie", "personality", "types", "filters"):
        need(src[k] == dst[k], k)
    for label, item in [("object", src), ("node", dst)]:
        print(label, "FDE", hex(item["fde"]) if "fde" in item else "object", "CFA", item["cfa"].hex(),
              "LSDA", item["lsda"].hex(), "sites", item["sites"])
    cfa = src["cfa"].rstrip(b"\0")
    need(cfa.count(b"\x0e\xd0\x02") == 2 and
         cfa.replace(b"\x0e\xd0\x02", b"\x0e\xe0\x02") == dst["cfa"].rstrip(b"\0"), "CFA")
    need(len(src["sites"]) == 14, "LSDA count")
    for i, ((start, length, pad, action), target) in enumerate(zip(src["sites"], dst["sites"], strict=True)):
        need((start + (8 if 1 <= i <= 4 else 0), length + (8 if i == 0 else 0),
              pad, action) == target, "LSDA site")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node #115", elf.TARGET_SHA256, "capstone", cs.__version__)
    site = 0x4c0f889
    need(0x4c0e870 + t.fde_extent(0x4c0e870) == 0x4c10f0d
         and t.read(site, 5) == b"\xe8" + struct.pack("<i", VA-site-5), "caller")
    print("direct call", hex(site), t.read(site, 5).hex(), hex(VA))
    data(t)
    a, b = [read_build(path, "oracle") for path in args.builds]
    sym, = [s for s in a if "6oracle17h" in s]
    body, rel, path = a[sym]
    raw = t.read(VA, t.fde_extent(VA))
    need((body, rel) == b[sym][:2] and len(body) == len(raw) == 1064, "whole bodies")
    metrics = elf.bp.compare(body, raw, [])
    print("raw", metrics["raw_equal_bytes"], "of", len(raw), "no mask")
    print("source", body.hex())
    print("target", raw.hex())
    rows, branches, stack = pair(body, raw, rel)
    print("pairs", len(instructions(body)), "branches", len(branches), "stack", len(stack),
          "fields", len(rows), "shifted", sum(r["offset"] != r["target_offset"] for r in rows))
    print("stack", stack)
    print("branches", branches)
    unwind(uw.load_target(), path, b[sym][2], sym)
    for off in [141, 13, stack[0][2]+4] + [r["target_offset"] for r in rows] + [
            off+1 if raw[off] != 15 else off+2 for _, _, off, _ in branches]:
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            pair(body, bytes(bad), rel)
        except (KeyError, ValueError):
            continue
        raise ValueError(f"undetected change at {off}")
    print("controls rejected", len(branches)+len(rows)+3)
    records = [dict(start=VA, end=VA+len(raw), symbol=sym, operands=rows, branches=branches,
                    stack=stack, source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw), **metrics)]
    for idx in (2, 3, 4, 7, 9, 17, 18, 19, 29, 30):
        child = rows[idx]["symbol"].removeprefix(".text.")
        addr = DEST[idx]
        code, fields, _ = a[child]
        need((code, fields) == b[child][:2], "repeated helper")
        captured = t.read(addr, t.fde_extent(addr))
        stats = {}
        if len(code) == len(captured):
            stats = elf.bp.compare(code, captured, elf.strip(fields))
        need(bool(stats.get("relocation_qualified")) == (idx != 17), "helper result")
        print(hex(addr), child, len(code), len(captured), "outside differences",
              len(stats["non_relocation_difference_offsets"]) if stats else "unequal extents")
        print("source", code.hex())
        print("target", captured.hex())
        records.append(dict(start=addr, end=addr+len(captured), symbol=child,
                            source_length=len(code), source_body_sha256=elf.sha(code),
                            target_body_sha256=elf.sha(captured), source_fields=fields, **stats))
    for idx, vt in [(3, 0x64b1b90), (4, 0x64b1550)]:
        need(DEST[idx]+43+struct.unpack("<i", t.read(DEST[idx]+39, 4))[0] == vt, "map expectation")
    payload = dict(target="node115", sha256=elf.TARGET_SHA256, records=records)
    for name, blob in [("bodies.bin", body), ("records.json", (json.dumps(payload, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        need((HERE/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == "__main__":
    main()
