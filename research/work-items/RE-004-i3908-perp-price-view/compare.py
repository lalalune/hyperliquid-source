#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-004 #3908. Static comparison of Rust relocatable objects with Linux node #115."""
import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
VIEW, SPOT, EXT = STARTS = 0x366D200, 0x3DBDA80, 0x3DCC920
SIZES = [3340, 1261, 1261]
PROFILES = ["grouped", "expanded"]
MISSING = b"\x1bMissing price, keeping old \xc0\r price asset=\xc0\r oracle_kind=\xc0\0"
CD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
CD.detail = True

# Independently pinned VA for each compiled reference, in call-site order.
# A GOT operand addresses the slot, not the function designated by its addend.
DISPLAY = [0x64E8C68, 0x64E8090, 0x64E8098, 0x43AF28, 0x64DF6E8, 0x64E0C10]
LOOKUP = [0x45547E0, 0x64E6128]
ITER_REFS = [
    0x390CF80, 0x366C160, 0x64DF480, 0x390CF80, 0x366C160, 0x366C160,
    0x43BD910, 0x64DF4A0, 0x390CF80, 0x64DF4A0, 0x390CF80, 0x64DF498,
    0x3D8CED0, 0x64DF4A0, 0x63F0A50, 0x64DF4C0, 0x3D8CED0, 0x63F0A50, 0x64DF4C0,
]
ROOT_REFS = (
    [SPOT, 0x3CC57C0, EXT, 0x3CC57C0, 0x4479C90]
    + LOOKUP + DISPLAY + LOOKUP * 2 + DISPLAY
    + [0x64DF4A0, 0x3908620] * 3
    + [0x6468E50, 0x64DF520, 0x6468E50, 0x64DF870, 0x64DF4A0]
    + [0x36D1030] * 3 + [0x36D55C0, 0x36DE8C0, 0x36CD6C0, 0x63F0A50, 0x64DF4C0]
)
GOT = {
    0x64E6128: 0x43BBBF0, 0x64E8C68: 0x35C2D20, 0x64E8090: 0x46F3B70,
    0x64E8098: 0x3D66320, 0x64DF6E8: 0x141E3A0, 0x64E0C10: 0x5C8B150,
    0x64DF4A0: 0x635DE30, 0x64DF520: 0x1681DA0, 0x64DF870: 0x1681DC0,
    0x64DF4C0: 0x1680CAB, 0x64DF480: 0x6355830, 0x64DF498: 0x141E264,
}
SYMBOLS = {
    SPOT: "alloc..vec..spec_from_iter..SpecFromIter", EXT: "alloc..vec..spec_from_iter..SpecFromIter",
    0x3CC57C0: "9from_rows", 0x4479C90: "5probe4mark", 0x45547E0: "5probe4ring",
    0x43BBBF0: "8grow_one", 0x35C2D20: "risk..types..Source", 0x46F3B70: "risk..Wire",
    0x3D66320: "risk..types..OracleKind", 0x43AF28: "anon.", 0x141E3A0: "12format_inner",
    0x5C8B150: "6StringE8grow_one", 0x635DE30: "_rjem_sdallocx", 0x3908620: "10dying_next",
    0x6468E50: "rel.ro.", 0x1681DA0: "panic_const_add_overflow", 0x1681DC0: "panic_const_mul_overflow",
    0x36D1030: "core..num..nonzero..NonZero", 0x36D55C0: "risk..types..Price",
    0x36DE8C0: "alloc..string..String", 0x36CD6C0: "probe..rows..Hybrid",
    0x63F0A50: "_Unwind_Resume", 0x1680CAB: "panic_in_cleanup", 0x390CF80: "10dying_next",
    0x366C160: "5probe10checked_px", 0x6355830: "_rjem_malloc",
    0x43BD910: "21do_reserve_and_handle", 0x141E264: "12handle_error",
    0x3D8CED0: "filter_map..FilterMap",
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(b, va):
    ins = list(CD.disasm(b, va))
    assert sum(i.size for i in ins) == len(b)
    return ins


def xrefs(target, read, slots):
    """Enumerate candidate direct calls/jumps and indirect FF15/25 via relative slots."""
    text = target.secs[".text"]
    lower, upper = text["offset"], text["offset"] + text["size"]
    delta = text["address"] - lower
    slot = {k: v for k, v in slots.items() if v in STARTS}
    assert slot == {0x64E7CA8: VIEW}
    starts = sorted(target.fdes)
    result = []
    for op, dests in [(b"\xe8", STARTS), (b"\xe9", STARTS), (b"\xff\x15", slot), (b"\xff\x25", slot)]:
        at = lower
        while (pos := target.data.find(op, at, upper - 4)) >= 0:
            at = pos + 1
            site = pos + delta
            dest = site + len(op) + 4 + struct.unpack_from("<i", target.data, pos + len(op))[0]
            if dest not in dests:
                continue
            start = starts[bisect_right(starts, site) - 1]
            size = target.fdes[start]["end"] - start
            assert start <= site < start + size
            body = read(start, size)
            ins = {i.address: i for i in decode(body, start)}
            if site not in ins:
                continue
            i = ins[site]
            assert i.mnemonic == "call" and i.size == len(op) + 4
            result.append(dict(caller=start, size=size, caller_sha256=sha(body),
                               site=site, instruction=i.bytes.hex(), operand=dest,
                               target=slot.get(dest, dest)))
    assert sorted((r["caller"], r["site"], r["target"]) for r in result) == sorted([
        (a, a + 0x5F8, VIEW) for a in (0x2C509B0, 0x55BEF10, 0x55C0010)
    ] + [(VIEW, 0x366D31C, SPOT), (VIEW, 0x366D3C0, EXT)])
    return sorted(result, key=lambda r: r["site"])


def metadata(target, read, slots):
    # Match the target's display literals, overflow location and PLT jump.
    assert read(0x43AF28, len(MISSING)) == MISSING
    loc = 0x6468E50
    assert struct.unpack("<QQII", read(loc, 24)) == (0, 19, 32, 14)
    assert slots[loc] == 0x448F4E and read(slots[loc], 19) == b"l1/src/asset/pdi.rs"
    labels = {0x79C41B: "oracle", 0x79C421: "reference", 0x45A114: "Spot",
              0x459EC4: "Mark", 0x7BD36C: "ExternalPerp"}
    for va, s in labels.items():
        assert read(va, len(s)) == s.encode()
    addr = 0x63F0A50
    stub = read(addr, 6)
    assert stub[:2] == b"\xff\x25" and addr + 6 + struct.unpack_from("<i", stub, 2)[0] == 0x64EE178
    with (ROOT / u.TARGET).open("rb") as f:
        elf = ELFFile(f)
        plt = elf.get_section_by_name(".rela.plt")
        syms = elf.get_section(plt["sh_link"])
        rel, = (r for r in plt.iter_relocations() if r["r_offset"] == 0x64EE178)
        assert rel["r_info_type"] == 7 and syms.get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume"
    for a, b in GOT.items():
        assert slots[a] == b and read(a, 8) == bytes(8)
    helpers = []
    for a in sorted(set(SYMBOLS) - set(STARTS) - {0x6468E50, 0x43AF28, addr} | {0x3BE28A0}):
        size = target.fdes[a]["end"] - a
        helpers.append(dict(start=a, size=size, sha256=sha(read(a, size))))
    return dict(labels=labels, missing_hex=MISSING.hex(), panic_path="l1/src/asset/pdi.rs",
                panic_line=32, panic_column=14, plt_hex=stub.hex(), got=GOT, helpers=helpers)


def capture(folder):
    functions, data = {}, {}
    for path in sorted(folder.glob("libprobe.*probe.*rcgu.o")):
        obj = u.Object(path.read_bytes())
        for name, _, idx, value, size in obj.syms:
            if idx and idx < len(obj.sh) and size == len(MISSING):
                data[obj.text(name)] = obj.section(idx)[value:value+size]
        for names, idx, value, size in obj.functions():
            body, _ = obj.body(idx, value, size)
            fields = []
            for off, (kind, sym, addend) in sorted(obj.relocations(idx).items()):
                if value <= off < value + size:
                    fields.append(dict(offset=off-value, width=4, kind=kind, addend=addend,
                                       symbol=obj.symbol(sym)))
            for name in names:
                functions[name] = (body, fields, obj, idx, value)
    refs = functions["view"][1]
    spot, ext = [r["symbol"] for r in refs if "SpecFromIter" in r["symbol"]]
    assert spot != ext
    picked = [("view", functions["view"]), (spot, functions[spot]), (ext, functions[ext])]
    for r in refs:
        if r["kind"] == 2 and "anon." in r["symbol"] and "rel.ro." not in r["symbol"]:
            assert data[r["symbol"]] == MISSING
    return picked, functions


def verify_field(start, source, target, field, ref, ins):
    off, kind, symbol = field["offset"], field["kind"], field["symbol"]
    dst = GOT.get(ref, ref)
    assert field["addend"] == -4 and field["width"] == 4
    assert kind == (9 if ref in GOT else 2 if ref in (0x6468E50, 0x43AF28) else 4)
    assert SYMBOLS[dst] in symbol
    assert source[off:off+4] == bytes(4)
    assert target[off:off+4] == struct.pack("<i", ref - (start + off + 4))
    if kind == 4:
        assert ins.mnemonic == "call" and ins.imm_size == 4 and ins.operands[0].imm == ref
        field_pos = ins.address + ins.imm_offset
    else:
        assert ins.mnemonic == ("lea" if kind == 2 else "mov" if ref in DISPLAY[:3] else "call")
        assert ins.disp_size == 4 and "rip" in ins.op_str
        assert ins.address + ins.size + ins.disp == ref
        field_pos = ins.address + ins.disp_offset
    assert field_pos == start + off == ins.address + ins.size - 4


def fail_if_accepted(check):
    try:
        check()
    except (ValueError, AssertionError):
        return
    raise AssertionError("negative control accepted")


def verify(start, source, expected, fields, functions, obj, idx, value):
    target_ins = decode(expected, start)
    source_ins = decode(source, start)
    assert [(i.address, i.mnemonic, i.size) for i in target_ins] == [
        (i.address, i.mnemonic, i.size) for i in source_ins]
    sites = {i.address for i in target_ins}
    jumps = [i for i in target_ins if i.group(cs.CS_GRP_JUMP)]
    for i in jumps:
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in sites
    refs = ROOT_REFS if start == VIEW else ITER_REFS
    instructions = [(n, i) for n, i in enumerate(target_ins)
                    if i.mnemonic == "call" or "rip" in i.op_str]
    locs = []
    for n, (field, ref, (pos, ins)) in enumerate(zip(fields, refs, instructions, strict=True)):
        verify_field(start, source, expected, field, ref, ins)
        for key, val in (("symbol", "wrong"), ("kind", 0), ("addend", 0),
                         ("offset", field["offset"] + 1)):
            fail_if_accepted(lambda: verify_field(start, source, expected, {**field, key: val}, ref, ins))
        bad_target = bytearray(expected)
        bad_target[field["offset"]] ^= 1
        fail_if_accepted(lambda: verify_field(start, source, bad_target, field, ref, ins))
        assert not compare(source, expected, fields[:n]+fields[n+1:])["relocation_qualified"]
        field.update(site=ins.address, operand=ref, destination=GOT.get(ref, ref))
        if ref == 0x366C160:
            prev = target_ins[pos-1]
            assert (prev.mnemonic, prev.op_str) == (
                ("xor", "r8d, r8d") if start == SPOT else ("mov", "r8d, 2"))
        if ref in (0x366C160, 0x4479C90, 0x45547E0):
            thunk, rel, *_ = functions[field["symbol"]]
            onward, = rel
            assert decode(thunk, 0)[0].mnemonic == "jmp" and len(thunk) == onward["offset"] + 4
            assert {0x366C160:"risk8validate", 0x4479C90:"marks", 0x45547E0:"binary_search_by"}[ref] in onward["symbol"]
            field.update(thunk_hex=thunk.hex(), forwards_to=onward["symbol"])
        elif ref == 0x6468E50:
            _, sym, _ = obj.relocations(idx)[value + field["offset"]]
            _, _, sec, addr, _ = obj.syms[sym]
            ptr, size, line, col = struct.unpack_from("<QQII", obj.section(sec), addr)
            kind, name, add = obj.relocations(sec)[addr]
            _, _, sec2, base, _ = obj.syms[name]
            path = obj.section(sec2)[base+add:base+add+size]
            assert (ptr, kind, path) == (0, 1, b"probe.rs")
            locs.append(dict(path=path.decode(), line=line, column=col))
    fail_if_accepted(lambda: compare(source[:-1], expected, fields))
    fail_if_accepted(lambda: compare(source+b"\xcc", expected, fields))
    assert not compare(source, expected[1:]+b"\xcc", fields)["relocation_qualified"]
    # Test a corrupt opcode for every instruction. The entire stream is compared
    # again with no disassembly or instruction abstraction by byte_progress.
    for i in target_ins:
        bad = bytearray(source)
        bad[i.address-start] ^= 1
        assert not compare(bad, expected, fields)["relocation_qualified"]
    return dict(instructions=len(target_ins), local_jumps=len(jumps), compiled_locations=locs,
                controls=dict(changed_opcodes=len(target_ins), omitted_fields=len(fields),
                              changed_symbol_kind_addend_offset_or_destination=5*len(fields),
                              short_long_shifted=3))


def render(frame):
    return {k: x.hex() if isinstance(x, bytes) else x for k, x in frame.items() if k in u.FIELDS}


def run(directory):
    target = u.load_target()
    assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

    def read(va, size):
        sec, = (s for s in target.secs.values() if s["address"] and
                s["address"] <= va and va+size <= s["address"]+s["size"])
        at = sec["offset"] + va - sec["address"]
        return target.data[at:at+size]

    rel = target.secs[".rela.dyn"]
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", read(rel["address"], rel["size"])) if k == 8}
    _, rows, _ = fde_extents(target.data)
    assert len(rows) == 135313
    fdes = {r["start"]: r for r in rows}
    meta = metadata(target, read, slots)
    calls = xrefs(target, read, slots)
    print(len(rows), "FDEs, incoming calls", [hex(c["site"]) for c in calls])
    objects = [capture(directory / p) for p in PROFILES]
    result = dict(target=u.TARGET, target_sha256=u.SHA256, callers=calls, data=meta, records=[])
    bodies = bytearray()
    for i, (start, size) in enumerate(zip(STARTS, SIZES, strict=True)):
        row = fdes[start]
        assert row["section"] == ".text" and row["end"] == start + size
        gap = row["next_index_upper_bound"] - row["end"]
        assert gap == [4, 3, 3][i] and read(row["end"], gap) == b"\xcc"*gap
        expected = read(start, size)
        profile = int(start != VIEW)
        picked, functions = objects[profile]
        name, (source, fields, obj, idx, value) = picked[i]
        assert len(source) == size
        assert source != expected
        compiled, actual = obj.frame(idx, value), target.frame(start)
        assert not u.differences(compiled, actual) and u.cause(compiled, actual) == "equal"
        record = verify(start, source, expected, fields, functions, obj, idx, value)
        assert record["instructions"] == [679, 287, 288][i]
        metrics = compare(source, expected, fields)
        assert metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == [3189, 1186, 1187][i]
        negative, (other, bad_fields, *_rest) = objects[1-profile][0][i]
        assert len(other) == [3358, 1073, 1073][i]
        fail_if_accepted(lambda: compare(other, expected, bad_fields))
        if start != VIEW:
            assert not compare(picked[3-i][1][0], expected, fields)["relocation_qualified"]
        record.update(start=start, end=start+size, profile=PROFILES[profile], symbol=name,
                      source_body_sha256=sha(source), source_offset=len(bodies),
                      target_body_sha256=sha(expected), target_hex=expected.hex(),
                      fde=row, gap_int3=gap, unwind=render(compiled), unwind_cause="equal",
                      relocations=fields, compare=metrics,
                      negative=dict(profile=PROFILES[1-profile], symbol=negative, body_hex=other.hex(),
                                    body_sha256=sha(other), size=len(other), relocations=bad_fields,
                                    reason="unequal extent"))
        result["records"].append(record)
        bodies += source
        print(hex(start), PROFILES[profile], size, "raw equal", metrics["raw_equal_bytes"],
              "fixed equal", metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "relocations", len(fields), "unwind equal", "other profile rejected", len(other))
    return {"bodies.bin": bytes(bodies), "census.json": (json.dumps(result, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true", help="save the new evidence instead of comparing")
    args = parser.parse_args()
    for filename, data in run(args.build).items():
        if args.write:
            (HERE / filename).write_bytes(data)
        else:
            assert (HERE / filename).read_bytes() == data, filename
        print(filename, len(data), sha(data))
