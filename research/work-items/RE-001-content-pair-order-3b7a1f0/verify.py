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
    assert len(ins) == 6 and sum(i.size for i in ins) == len(code)
    regs = {"al": [32*(n-1)]}
    stack, reads = {}, []
    for i in ins:
        assert i.mnemonic in ("mov", "movups")
        dst, src = i.operands
        if src.type == X86_OP_IMM:
            assert src.imm == n and dst.size == 8
            payload = [("literal", byte) for byte in n.to_bytes(8, "little")]
        elif src.type == X86_OP_REG:
            payload = regs[i.reg_name(src.reg)]
        else:
            assert src.type == X86_OP_MEM and not src.mem.index and not src.mem.segment
            assert i.reg_name(src.mem.base) == "r12" and src.size == 16
            payload = list(range(src.mem.disp, src.mem.disp+16))
            reads.append(payload)
        assert len(payload) == dst.size
        if dst.type == X86_OP_REG:
            name = i.reg_name(dst.reg)
            assert name in ("xmm0", "xmm1") and name not in regs
            regs[name] = payload
        else:
            assert dst.type == X86_OP_MEM and not dst.mem.index and not dst.mem.segment
            assert i.reg_name(dst.mem.base) == "rsp"
            for k, v in enumerate(payload, dst.mem.disp):
                assert k not in stack or stack[k] == v
                stack[k] = v
    expected = dict(enumerate(range(32*(n-1), 32*n), tag))
    expected.update(enumerate([("literal", byte) for byte in n.to_bytes(8, "little")], count))
    assert stack == expected and len(reads) == 2
    assert set(reads[0]) & set(reads[1]) == {32*(n-1)+16}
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
        assert r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)
        assert src[off:off+4] == bytes(4)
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
    assert call.mnemonic == "call" and call.bytes[0] == 232 and call.operands[0].imm == a
    rec = dict(reader=frames[a], caller=frames[caller], site=site, call=call.bytes.hex(),
               target=dst.hex(), target_sha256=pair.sha(dst), status="unmatched", builds=[])
    for level, length in [(2, normal), (1, reduced)]:
        units = pair.objects(root / f"{name}-{level}")
        (obj, sym, sec), = [v for k, v in units.items() if "Keyword" in k and
                            "next_element_seed" in k and "SeqDeserializer" in k]
        src = sec.data()
        assert len(src) == length
        fields = []
        for r, ref in pair.refs(obj, sec):
            symbol = ref.name or obj.get_section(ref["st_shndx"]).name
            assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
            fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=-4, symbol=symbol))
        result = dict(mir=level, symbol=sym.name, source=src.hex(), sha256=pair.sha(src),
                      relocations=fields, extent_equal=len(src) == len(dst))
        rec["builds"].append(result)
        if len(src) != len(dst):
            continue
        mask = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
        diff = [j for j, (u, v) in enumerate(zip(src, dst)) if u != v and j not in mask]
        assert diff
        result.update(raw_equal=sum(x == y for x, y in zip(src, dst)),
                      outside_fields=len(src)-len(mask), mismatches=diff)
        if level == 2:
            assert len(diff) == 712
            continue
        assert len(diff) == differences
        result["unwind"] = pair.nested.unwind(obj, sym, frames[a], read)
        decoded = list(md.disasm(src, 0))
        assert sum(i.size for i in decoded) == len(src)
        ends = {i.address+i.size: i for i in decoded}
        dests, helpers = [], {}
        for f in fields:
            off = f["offset"]
            ins = ends[off+4]
            if f["kind"] == 4:
                assert ins.mnemonic == "call" and ins.imm_size == 4
            else:
                assert ins.disp_size == 4 and any(
                    op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands)
            dest = pair.nested.rel(dst, off, a)+4
            dests.append(dest)
            if f["kind"] == 9:
                expected, role = pair.SLOTS[dest]
                assert dynamic[dest] == expected and role in f["symbol"]
                f["slot"] = expected
            if f["kind"] == 4 and dest != pair.RESUME:
                if dest not in helpers:
                    helpers[dest] = helper_comparison(units, f["symbol"], dest, frames, read)
                assert helpers[dest]["symbol"] == f["symbol"]
            f["destination"] = dest
        result["helpers"] = helpers
        scalar = name == "scalar-json"
        tuple_table = 0x646f7d8 if scalar else 0x646f8d8
        release = pair.FREE if scalar else 0x3b5f380
        assert dests == [
            tuple_table, pair.LENGTH, pair.DROP, 0x3b52b70, pair.FREE, 0x3b52b70,
            tuple_table, pair.LENGTH, pair.FREE, 0x3975910 if scalar else 0x3a9f2e0,
            pair.DROP, tuple_table, pair.INVALID, pair.EXPECT, pair.LENGTH, release,
            pair.LOC, pair.ADD, release, pair.RESUME, pair.FREE, pair.DROP, pair.CLEAN,
            pair.CONTENT, pair.RESUME, pair.CLEAN,
        ]
        for dest, helper in helpers.items():
            if dest == 0x3b52b70:
                assert (helper["source_length"], helper["target_length"]) == (118, 382)
            elif dest == 0x3a9f2e0:
                assert (helper["source_length"], helper["target_length"]) == (344, 400)
            else:
                assert helper["mismatches"] == []
        assert fields[3]["symbol"] == fields[5]["symbol"]
        assert "visit_newtype_struct" in fields[3]["symbol"]
        assert read(pair.LOC+16, 8) == bytes.fromhex("2706000015000000")
        assert read(dynamic[pair.LOC], 61).endswith(b"/serde/src/private/de.rs")
        for table, method in [(tuple_table, 0x38db600), (pair.EXPECT, 0x5c4ef80)]:
            assert dynamic[table+24] == method
        placed = pair.place(a, src, fields, dests)
        assert [j for j, (x, y) in enumerate(zip(placed, dst)) if x != y] == diff
        assert placed != dst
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

        assert compatible(dst)
        assert not any(compatible(v) for v in [dst[:-1], dst+b"\0", read(a+1, len(dst)), read(a-1, len(dst))])
        for f in fields:
            bad = bytearray(dst)
            bad[f["offset"]] ^= 1
            assert not compatible(bad)
        schedules = []
        pos = 0
        for n, (lo, hi, tag, count) in enumerate(blocks[name], 1):
            assert dst[pos:lo] == placed[pos:lo] and not mask.intersection(range(lo, hi))
            assert lo in ends and hi in ends
            for i in decoded:
                if i.group(cs.CS_GRP_JUMP):
                    assert i.operands[0].type == X86_OP_IMM and not lo < i.operands[0].imm < hi
            tr, ti = schedule(dst[lo:hi], tag, count, n)
            cr, ci = schedule(placed[lo:hi], tag, count, n)
            assert tr == cr and sorted(ti) == sorted(ci) and ti != ci
            assert sorted(bytes(i.bytes) for i in md.disasm(dst[lo:hi], 0)) == sorted(
                bytes(i.bytes) for i in md.disasm(placed[lo:hi], 0))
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
        assert dst[pos:] == placed[pos:]
        result["schedules"] = schedules
    return rec


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'for i in a b; do bash "$p/build.sh" pair-shared-$i; done', 'python3 -B "$p/verify.py" work/pair-shared-{a,b}', 'node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 3.12.3 5.0.7 0.33', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ae10113fa0600f4016b0000df0212e50600830312fa0600d50370d00600e3040aad0600ed047a0000e70514ad06009e060d8f0700ab06520000fd060a89070192070da707019f070e00007f0000000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ae10113fa0600f4016b0000df0212e50600830312fa0600d50370d00600e3040aad0600ed047a0000e70514ad06009e060d8f0700ab06520000fd060a89070192070da707019f070e00007f0000000000000000', 'scalar-json 0x3b7a1f0 2 938 941 None None extent mismatch', 'scalar-json 0x3b7a1f0 1 941 941 774 837 70', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014be10113cb0700f4017a0000ee0212b60700920315cb0700e70373a10700be050a8c0700c8058f010000d706148c0700fd060de007008a07440000ce070ada0701e3070df80701f0070e00007f00000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014be10113cb0700f4017a0000ee0212b60700920315cb0700e70373a10700be050a8c0700c8058f010000d706148c0700fd060de007008a07440000ce070ada0701e3070df80701f0070e00007f00000000000000', 'text-json 0x3b77e30 2 1022 1022 211 918 712', 'text-json 0x3b77e30 1 1022 1022 848 918 76', 'scalar-rmp 0x3b7ace0 2 1100 1116 None None extent mismatch', 'scalar-rmp 0x3b7ace0 1 1109 1116 None None extent mismatch', 'text-rmp 0x3b80160 2 1301 1311 None None extent mismatch', 'text-rmp 0x3b80160 1 1298 1311 None None extent mismatch', 'Four unmatched controls, two builds agree. c2acf091027e0e3df53f6e9f6d3da7ec08a5eb8904a41eb82ffdee8c70d5df98', 'python3 -B "$p/census.py" work/pair-shared-{a,b}', 'node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 3.12.3 5.0.7 0.33', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ae10113fa0600f4016b0000df0212e50600830312fa0600d50370d00600e3040aad0600ed047a0000e70514ad06009e060d8f0700ab06520000fd060a89070192070da707019f070e00007f0000000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ae10113fa0600f4016b0000df0212e50600830312fa0600d50370d00600e3040aad0600ed047a0000e70514ad06009e060d8f0700ab06520000fd060a89070192070da707019f070e00007f0000000000000000', 'scalar-json 0x3b7a1f0 941 844 837', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014be10113cb0700f4017a0000ee0212b60700920315cb0700e70373a10700be050a8c0700c8058f010000d706148c0700fd060de007008a07440000ce070ada0701e3070df80701f0070e00007f00000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014be10113cb0700f4017a0000ee0212b60700920315cb0700e70373a10700be050a8c0700c8058f010000d706148c0700fd060de007008a07440000ce070ada0701e3070df80701f0070e00007f00000000000000', 'text-json 0x3b77e30 1022 924 918', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ce50113a90800f8017a0000f20212940800960312a90800fc03b701820800cb050ae20700d505a7010000fc061ce20700d3070dbe0800e0074c0000ac080ab80801c1080dd60801ce080e00007f000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014ce50113a90800f8017a0000f20212940800960312a90800fc03b701820800cb050ae20700d505a7010000fc061ce20700d3070dbe0800e0074c0000ac080ab80801c1080dd60801ce080e00007f000000000000', 'scalar-rmp 0x3b7ace0 1116 1015 1012', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014cf80113e909008b027c0000870312d40900ab0312e909009404c301c20900e9060dad0900f606dc010000d20819ad09009e090d810a00ab09410000ec090dfb0901840a0d990a01910a0e00007f000000000000', 'CFI equal, FDE lengths 84 84 LSDA ff9b51014cf80113e909008b027c0000870312d40900ab0312e909009404c301c20900e9060dad0900f606dc010000d20819ad09009e090d810a00ab09410000ec090dfb0901840a0d990a01910a0e00007f000000000000', 'text-rmp 0x3b80160 1311 1210 1207', 'bodies.bin 1dac1b6990e13cdfe9da0bc9b90246f41d6d6ca00ee19d4c2edf807ef8974a7a', 'census.json e1f3ecb9aecff4db6795510bf7a1461a295b2c4e44ae9508aa570beee703c311']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    assert __debug__
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert pair.sha(image) == pair.SHA
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    dynamic = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and not r["r_info_sym"]}

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    one, two = map(Path, sys.argv[1:3])
    assert one.resolve() != two.resolve()
    print("node #115", pair.SHA, sys.version.split()[0], cs.__version__, pair.elftools.__version__)
    rows = []
    for name in cases:
        row = inspect(one, name, frames, read, dynamic)
        assert row == inspect(two, name, frames, read, dynamic)
        rows.append(row)
        for b in row["builds"]:
            print(name, hex(row["reader"]["start"]), b["mir"], len(b["source"])//2,
                  len(row["target"])//2, b.get("raw_equal"), b.get("outside_fields"),
                  len(b["mismatches"]) if b["extent_equal"] else "extent mismatch")
    out = (json.dumps(dict(sha256=pair.SHA, records=rows), indent=2)+"\n").encode()
    path = here/"records.json"
    if sys.argv[3:] == ["--write"]:
        path.write_bytes(out)
    assert path.read_bytes() == out
    print("Four unmatched controls, two builds agree.", pair.sha(out))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    main()
