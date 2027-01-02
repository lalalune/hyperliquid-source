"""Static #115 comparisons. Negative controls for the shared builds in census.py."""
import importlib.util
import io
import json
from pathlib import Path
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "pair", "research/work-items/RE-001-unvalidated-pairs-3b7cc20/census.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# Reader, caller, call site, default and reduced MIR lengths, differences.
cases = {
    "scalar-json": (0x3b7a1f0, 0x377ee30, 0x377ef00, 938, 941, 70),
    "text-json": (0x3b77e30, 0x37b8ca0, 0x37b8d95, 1022, 1022, 76),
    "scalar-rmp": (0x3b7ace0, 0x37855e0, 0x378569d, 1100, 1109, None),
    "text-rmp": (0x3b80160, 0x37a9700, 0x37a97e5, 1301, 1298, None),
}
pair.nested.MATCHES = {v[0]: (v[4], 88) for v in cases.values()}
# start, end, tag slot, count slot. The two input elements are 32 bytes apart.
blocks = {
    "scalar-json": [(0x120, 0x143, 0x68, 0x38), (0x213, 0x236, 0x40, 0x38)],
    "text-json": [(0x120, 0x14c, 0x90, 0x68), (0x222, 0x248, 0x70, 0x68)],
}


def schedule(code, tag, count, n):
    """Symbolic bytes, assuming valid disjoint sequence and stack storage."""
    ins = list(md.disasm(code, 0))
    if not (len(ins) == 6 and sum(i.size for i in ins) == len(code)):
        raise AssertionError()
    regs = {"al": [32*(n-1)]}
    stack, reads = {}, []
    for i in ins:
        if not (i.mnemonic in ("mov", "movups")):
            raise AssertionError()
        dst, src = i.operands
        if src.type == X86_OP_IMM:
            if not (src.imm == n and dst.size == 8):
                raise AssertionError()
            payload = [("literal", byte) for byte in n.to_bytes(8, "little")]
        elif src.type == X86_OP_REG:
            payload = regs[i.reg_name(src.reg)]
        else:
            if not (src.type == X86_OP_MEM and not src.mem.index and not src.mem.segment):
                raise AssertionError()
            if not (i.reg_name(src.mem.base) == "r12" and src.size == 16):
                raise AssertionError()
            payload = list(range(src.mem.disp, src.mem.disp+16))
            reads.append(payload)
        if not (len(payload) == dst.size):
            raise AssertionError()
        if dst.type == X86_OP_REG:
            name = i.reg_name(dst.reg)
            if not (name in ("xmm0", "xmm1") and name not in regs):
                raise AssertionError()
            regs[name] = payload
        else:
            if not (dst.type == X86_OP_MEM and not dst.mem.index and not dst.mem.segment):
                raise AssertionError()
            if not (i.reg_name(dst.mem.base) == "rsp"):
                raise AssertionError()
            for k, v in enumerate(payload, dst.mem.disp):
                if not (k not in stack or stack[k] == v):
                    raise AssertionError()
                stack[k] = v
    expected = dict(enumerate(range(32*(n-1), 32*n), tag))
    expected.update(enumerate([("literal", byte) for byte in n.to_bytes(8, "little")], count))
    if not (stack == expected and len(reads) == 2):
        raise AssertionError()
    if not (set(reads[0]) & set(reads[1]) == {32*(n-1)+16}):
        raise AssertionError()
    return regs, [i.mnemonic+" "+i.op_str for i in ins]


def helper_comparison(units, name, dest, frames, read):
    obj, _, sec = units[name.removeprefix(".text.")]
    src = sec.data()
    dst = read(dest, frames[dest]["end"]-dest)
    record = dict(source=src.hex(), target=dst.hex(), symbol=name,
                  source_length=len(src), target_length=len(dst))
    if len(src) != len(dst):
        record["status"] = "extent mismatch"
        return record
    mask, fields = set(), []
    for r, ref in pair.refs(obj, sec):
        off = r["r_offset"]
        if not (r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)):
            raise AssertionError()
        if not (src[off:off+4] == bytes(4)):
            raise AssertionError()
        mask.update(range(off, off+4))
        fields.append(dict(offset=off, kind=r["r_info_type"], width=4, addend=-4,
                           target=pair.nested.rel(dst, off, dest)+4,
                           symbol=ref.name or obj.get_section(ref["st_shndx"]).name))
    diff = [j for j, (x, y) in enumerate(zip(src, dst)) if j not in mask and x != y]
    record.update(raw_equal=sum(x == y for x, y in zip(src, dst)),
                  outside_fields=len(src)-len(mask), mismatches=diff, relocations=fields)
    return record


def inspect(root, name, frames, read, dynamic):
    a, caller, site, normal, reduced, differences = cases[name]
    dst = read(a, frames[a]["end"]-a)
    call, = [i for i in md.disasm(read(caller, frames[caller]["end"]-caller), caller)
             if i.address == site]
    if not (call.mnemonic == "call" and call.bytes[0] == 232 and call.operands[0].imm == a):
        raise AssertionError()
    rec = dict(reader=frames[a], caller=frames[caller], site=site, call=call.bytes.hex(),
               target=dst.hex(), target_sha256=pair.sha(dst), status="unmatched", builds=[])
    for level, length in [(2, normal), (1, reduced)]:
        units = pair.objects(root / f"{name}-{level}")
        (obj, sym, sec), = [v for k, v in units.items() if "Keyword" in k and
                            "next_element_seed" in k and "SeqDeserializer" in k]
        src = sec.data()
        if not (len(src) == length):
            raise AssertionError()
        fields = []
        for r, ref in pair.refs(obj, sec):
            symbol = ref.name or obj.get_section(ref["st_shndx"]).name
            if not (r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4):
                raise AssertionError()
            fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=-4, symbol=symbol))
        result = dict(mir=level, symbol=sym.name, source=src.hex(), sha256=pair.sha(src),
                      relocations=fields, extent_equal=len(src) == len(dst))
        rec["builds"].append(result)
        if len(src) != len(dst):
            continue
        mask = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
        diff = [j for j, (u, v) in enumerate(zip(src, dst)) if u != v and j not in mask]
        if not (diff):
            raise AssertionError()
        result.update(raw_equal=sum(x == y for x, y in zip(src, dst)),
                      outside_fields=len(src)-len(mask), mismatches=diff)
        if level == 2:
            if not (len(diff) == 712):
                raise AssertionError()
            continue
        if not (len(diff) == differences):
            raise AssertionError()
        result["unwind"] = pair.nested.unwind(obj, sym, frames[a], read)
        decoded = list(md.disasm(src, 0))
        if not (sum(i.size for i in decoded) == len(src)):
            raise AssertionError()
        ends = {i.address+i.size: i for i in decoded}
        dests, helpers = [], {}
        for f in fields:
            off = f["offset"]
            ins = ends[off+4]
            if f["kind"] == 4:
                if not (ins.mnemonic == "call" and ins.imm_size == 4):
                    raise AssertionError()
            else:
                if not (ins.disp_size == 4 and any(
                    op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands)):
                    raise AssertionError()
            dest = pair.nested.rel(dst, off, a)+4
            dests.append(dest)
            if f["kind"] == 9:
                expected, role = pair.SLOTS[dest]
                if not (dynamic[dest] == expected and role in f["symbol"]):
                    raise AssertionError()
                f["slot"] = expected
            if f["kind"] == 4 and dest != pair.RESUME:
                if dest not in helpers:
                    helpers[dest] = helper_comparison(units, f["symbol"], dest, frames, read)
                if not (helpers[dest]["symbol"] == f["symbol"]):
                    raise AssertionError()
            f["destination"] = dest
        result["helpers"] = helpers
        scalar = name == "scalar-json"
        tuple_table = 0x646f7d8 if scalar else 0x646f8d8
        release = pair.FREE if scalar else 0x3b5f380
        if not (dests == [
            tuple_table, pair.LENGTH, pair.DROP, 0x3b52b70, pair.FREE, 0x3b52b70,
            tuple_table, pair.LENGTH, pair.FREE, 0x3975910 if scalar else 0x3a9f2e0,
            pair.DROP, tuple_table, pair.INVALID, pair.EXPECT, pair.LENGTH, release,
            pair.LOC, pair.ADD, release, pair.RESUME, pair.FREE, pair.DROP, pair.CLEAN,
            pair.CONTENT, pair.RESUME, pair.CLEAN,
        ]):
            raise AssertionError()
        for dest, helper in helpers.items():
            if dest == 0x3b52b70:
                if not ((helper["source_length"], helper["target_length"]) == (118, 382)):
                    raise AssertionError()
            elif dest == 0x3a9f2e0:
                if not ((helper["source_length"], helper["target_length"]) == (344, 400)):
                    raise AssertionError()
            else:
                if not (helper["mismatches"] == []):
                    raise AssertionError()
        if not (fields[3]["symbol"] == fields[5]["symbol"]):
            raise AssertionError()
        if not ("visit_newtype_struct" in fields[3]["symbol"]):
            raise AssertionError()
        if not (read(pair.LOC+16, 8) == bytes.fromhex("2706000015000000")):
            raise AssertionError()
        if not (read(dynamic[pair.LOC], 61).endswith(b"/serde/src/private/de.rs")):
            raise AssertionError()
        for table, method in [(tuple_table, 0x38db600), (pair.EXPECT, 0x5c4ef80)]:
            if not (dynamic[table+24] == method):
                raise AssertionError()
        placed = pair.place(a, src, fields, dests)
        if not ([j for j, (x, y) in enumerate(zip(placed, dst)) if x != y] == diff):
            raise AssertionError()
        if not (placed != dst):
            raise AssertionError()
        # Preserve strict failure. Test the narrower observation separately.
        def compatible(candidate):
            if len(candidate) != len(placed):
                return False
            pos = 0
            for lo, hi, _, _ in blocks[name]:
                if placed[pos:lo] != candidate[pos:lo]:
                    return False
                pos = hi
            return placed[pos:] == candidate[pos:]

        if not (compatible(dst)):
            raise AssertionError()
        if not (not any(compatible(v) for v in [dst[:-1], dst+b"\0", read(a+1, len(dst)), read(a-1, len(dst))])):
            raise AssertionError()
        for f in fields:
            bad = bytearray(dst)
            bad[f["offset"]] ^= 1
            if not (not compatible(bad)):
                raise AssertionError()
        schedules = []
        pos = 0
        for n, (lo, hi, tag, count) in enumerate(blocks[name], 1):
            if not (dst[pos:lo] == placed[pos:lo] and not mask.intersection(range(lo, hi))):
                raise AssertionError()
            if not (lo in ends and hi in ends):
                raise AssertionError()
            for i in decoded:
                if i.group(cs.CS_GRP_JUMP):
                    if not (i.operands[0].type == X86_OP_IMM and not lo < i.operands[0].imm < hi):
                        raise AssertionError()
            tr, ti = schedule(dst[lo:hi], tag, count, n)
            cr, ci = schedule(placed[lo:hi], tag, count, n)
            if not (tr == cr and sorted(ti) == sorted(ci) and ti != ci):
                raise AssertionError()
            if not (sorted(bytes(i.bytes) for i in md.disasm(dst[lo:hi], 0)) == sorted(
                bytes(i.bytes) for i in md.disasm(placed[lo:hi], 0))):
                raise AssertionError()
            damaged = bytearray(dst[lo:hi])
            damaged[5] ^= 1
            try:
                schedule(damaged, tag, count, n)
            except AssertionError:
                pass
            else:
                raise AssertionError("changed source offset accepted")
            schedules.append(dict(offset=lo, end=hi, target=ti, source=ci))
            pos = hi
        if not (dst[pos:] == placed[pos:]):
            raise AssertionError()
        result["schedules"] = schedules
    return rec


def main():
    if not (__debug__):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (pair.sha(image) == pair.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    dynamic = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and not r["r_info_sym"]}

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    one, two = map(Path, sys.argv[1:3])
    if not (one.resolve() != two.resolve()):
        raise AssertionError()
    print("node #115", pair.SHA, sys.version.split()[0], cs.__version__, pair.elftools.__version__)
    rows = []
    for name in cases:
        row = inspect(one, name, frames, read, dynamic)
        if not (row == inspect(two, name, frames, read, dynamic)):
            raise AssertionError()
        rows.append(row)
        for b in row["builds"]:
            print(name, hex(row["reader"]["start"]), b["mir"], len(b["source"])//2,
                  len(row["target"])//2, b.get("raw_equal"), b.get("outside_fields"),
                  len(b["mismatches"]) if b["extent_equal"] else "extent mismatch")
    out = (json.dumps(dict(sha256=pair.SHA, records=rows), indent=2)+"\n").encode()
    path = here/"records.json"
    if sys.argv[3:] == ["--write"]:
        path.write_bytes(out)
    if not (path.read_bytes() == out):
        raise AssertionError()
    print("Four unmatched controls, two builds agree.", pair.sha(out))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
