"""Complete unequal-extent comparison for #115. No shared relocation mask."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x46AA570, 0x46AA753
WINDOW_PREFIX = "node115-re004-spot-pair-"
# Target instruction ordinal to (relocation type, source symbol fragment, ELF VA).
REFS = {
    18: (9, "class_token", 0x64E4EC8),
    56: (4, "4hash17h", 0x47172C0),
    60: (4, "12get_index_of", 0x3ED2280),
    67: (4, "4hash17h", 0x47172C0),
    71: (4, "12get_index_of", 0x3ED2280),
    99: (4, "drop_in_place", 0x46EC470),
    109: (2, "", 0x64768D8),
    110: (9, "unwrap_failed", 0x64DF830),
    111: (2, "", 0x6493B30),
    115: (9, "panic_bounds_check", 0x64DF620),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r["source_body_sha256"] == bodies_sha
    base = HERE.relative_to(ROOT).as_posix()
    body, evidence = base + "/bodies.bin", base + "/census.json"
    return {"evidence_sha256": {body: bodies_sha, evidence: census_sha}, "windows": [{
        "id": WINDOW_PREFIX + "46aa570", "component": "assets", "target": "node115",
        "label": "Wire number to spot pair, singleton codegen differs at 0x46aa570",
        "start": START, "end": END, "target_body_sha256": r["target_body_sha256"],
        "source_kind": "first-party clean-room rebuild", "comparison_mode": "extent-mismatch",
        "source": {"path": body, "encoding": "binary", "offset": 0,
                   "length": r["source_length"], "body_sha256": bodies_sha},
        "boundary_basis": "Full node .text FDE and unequal complete Rust STT_FUNC",
        "evidence": evidence,
    }]}


def extract(objects):
    roots = []
    for path in sorted(objects.glob("projection.*.rcgu.o")):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            symbols = e.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or "6lookup17h" not in sym.name:
                    continue
                sec = e.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size == 465
                rel = e.get_section_by_name(".rela" + sec.name)
                assert rel["sh_info"] == sym["st_shndx"]
                rows = []
                for r in rel.iter_relocations():
                    ref = symbols.get_symbol(r["r_info_sym"])
                    name = ref.name or e.get_section(ref["st_shndx"]).name
                    rows.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                     addend=r["r_addend"], symbol=name))
                pc, = [r for r in e.get_section_by_name(".rela.eh_frame").iter_relocations()
                       if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
                assert pc["r_info_type"] == 2 and pc["r_addend"] == 0
                at = pc["r_offset"] - 8
                frame = e.get_section_by_name(".eh_frame").data()
                roots.append((sec.data(), rows, frame[at:at+4+u32(frame, at)]))
    root, = roots
    return root


def u32(b, i):
    return struct.unpack_from("<I", b, i)[0]


def i32(b, i):
    return struct.unpack_from("<i", b, i)[0]


def decode(b):
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    ins = list(dis.disasm(b, 0))
    assert sum(i.size for i in ins) == len(b)
    return ins


def compare_cfg(source, target, rows):
    s, t = decode(source), decode(target)
    assert (len(s), len(t)) == (114, 116)
    # Preserve both singleton blocks verbatim, including both outgoing edges.
    assert source[0x167:0x187].hex() == (
        "4869c95801000048837c08600175224801c8488b4058488b18b801000000eb13")
    assert target[0x172:0x199].hex() == (
        "4869d158010000488b4c10604883f901750a4801d0488b4058488b1831c04883f901e9b2feffff")
    match = dict(zip(range(87), range(87)))
    match.update(zip(range(97, 116), range(95, 114)))
    branches = []
    resolved = []
    for n, m in match.items():
        a, b = t[n], s[m]
        assert a.mnemonic == b.mnemonic
        if n in REFS:
            kind, name, dst = REFS[n]
            row, = [r for r in rows if r["offset"] == b.address + b.size - 4]
            assert row["kind"] == kind and row["addend"] == -4 and name in row["symbol"]
            assert a.bytes[:-4] == b.bytes[:-4] and b.bytes[-4:] == bytes(4)
            assert START + a.address + a.size + i32(a.bytes, a.size-4) == dst
            resolved.append({**row, "target_site": hex(START+a.address), "target_ref": hex(dst)})
        elif a.group(capstone.CS_GRP_JUMP):
            dest, = [k for k in match if t[k].address == a.operands[0].imm]
            assert b.operands[0].imm == s[match[dest]].address
            branches.append([n, dest, a.size, b.size])
        else:
            assert a.bytes == b.bytes
    assert len(resolved) == len(rows) == 10
    return branches, resolved


def check_helpers(objects, rows, fdes, read):
    """Follow the actual root symbols, including both specializations of hash."""
    from byte_progress import compare
    definitions = {}
    for path in sorted(objects.glob("projection.*.rcgu.o")):
        with path.open("rb") as stream:
            e = ELFFile(stream)
            symbols = e.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if not any(part in sym.name for part in ("class_token", "IndexMap", "13DefaultHasher")):
                    continue
                sec = e.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                rel = e.get_section_by_name(".rela" + sec.name)
                fields = []
                if rel:
                    for r in rel.iter_relocations():
                        ref = symbols.get_symbol(r["r_info_sym"])
                        name = ref.name or e.get_section(ref["st_shndx"]).name
                        fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                           addend=r["r_addend"], symbol=name.removeprefix(".text.")))
                definitions[sym.name] = sec.data(), fields

    results = {}

    def visit(name, va):
        body, fields = definitions[name]
        assert len(body) == fdes[va]["end"] - va
        target = read(va, len(body))
        if hex(va) in results:
            prev = results[hex(va)]
            assert prev["source_hex"] == body.hex() and prev["fields"] == fields
            if name not in prev["symbols"]:
                prev["symbols"].append(name)
            return
        for r in fields:
            off = r["offset"]
            assert r["kind"] in (2, 4, 9) and r["addend"] == -4
            dst = va + off + 4 + i32(target, off)
            if r["kind"] == 4:
                assert dst in (0x47172C0, 0x3ED2180, 0x3ED2280, 0x45927A0)
                visit(r["symbol"], dst)
        metrics = compare(body, target, fields)
        assert metrics["raw_equal"] if va == 0x45927A0 else metrics["relocation_qualified"]
        print(hex(va), metrics["raw_equal_bytes"], "/", len(body), "raw,", len(fields), "relocations")
        results[hex(va)] = dict(symbols=[name], source_hex=body.hex(), target_hex=target.hex(),
                                source_sha256=sha(body), target_sha256=sha(target), fde=fdes[va],
                                destinations=[hex(va+r["offset"]+4+i32(target, r["offset"])) for r in fields],
                                fields=fields, **metrics)

    for row, dst in zip(rows[:5], (0x3C07600, 0x47172C0, 0x3ED2280, 0x47172C0, 0x3ED2280)):
        visit(row["symbol"], dst)
    assert len(results) == 5 and len(results["0x47172c0"]["symbols"]) == 2
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    source, rows, unwind = extract(args.objects)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == DIGEST
    secs = {s["name"]: s for s in sections(image)}

    def read(va, size):
        sec, = [s for s in secs.values() if s["address"] and
                s["address"] <= va and va+size <= s["address"]+s["size"]]
        off = va - sec["address"] + sec["offset"]
        return image[off:off+size]

    target = read(START, END-START)
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    f = fdes[START]
    assert f["end"] == END and f["lsda"] is None
    assert f["next_index_upper_bound"] == END+13 and read(END, 13) == b"\xcc"*13
    tf = image[f["fde"]:f["fde"]+4+u32(image, f["fde"])]
    assert u32(tf, 12) == len(target) and u32(unwind, 12) == len(source)
    assert len(tf) == len(unwind) == 72
    assert f["fde"]+8+i32(tf, 8) == START and f["fde"]+4-u32(tf, 4) == f["cie"]
    assert tf[16:47] == unwind[16:47] and tf[49:] == unwind[49:]
    assert tf[46] == 3 and struct.unpack_from("<H", tf, 47)[0] == 0x1a6
    assert struct.unpack_from("<H", unwind, 47)[0] == 0x194
    branches, refs = compare_cfg(source, target, rows)
    assert [(n, a-b) for n, _, a, b in branches if a != b] == [(49, 3), (62, 4), (75, 4)]
    rela = secs[".rela.dyn"]
    pointers = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])) if k == 8}
    got = {0x64E4EC8: 0x3C07600, 0x64DF830: 0x1680C10, 0x64DF620: 0x1680CBF}
    for slot, callee in got.items():
        assert pointers[slot] == callee
    locations = {}
    for p, suffix, line, column in [(0x64768D8, "l1/src/spot_meta.rs", 119, 33),
                                   (0x6493B30, "indexmap/src/map.rs", 762, 26)]:
        size, l, c = struct.unpack("<QII", read(p+8, 16))
        path = read(pointers[p], size).decode()
        assert path.endswith(suffix) and (l, c) == (line, column)
        locations[hex(p)] = [hex(pointers[p]), path, l, c]
    callers = {}
    for va in (0x2C6FA52, 0x2C6FE02):
        call = read(va, 9)
        assert call[0] == 0xe8 and va+5+i32(call, 1) == START and call[5:8] == b"\xa8\x01\x0f"
        callers[hex(va)] = call.hex()
    # Dispatch for tag fc in the error destructor, bypassing payload reads.
    base = 0x7D887C
    drop = [read(0x46EC470, 15), read(0x46EC4AB, 37),
            read(base + (0xfc-0xf0)*4, 4), read(0x46EC62A, 6)]
    assert drop[0].hex() == "41574156530fb7073def0000007f2c"
    assert drop[1].hex() == "3d5f0100007f530510ffffff83f8190f876a010000488d0db5c30efc486304814801c8ffe0"
    assert base + i32(drop[2], 0) == 0x46EC62A and drop[3].hex() == "5b415e415fc3"
    for pos in [0x13, 0x41, 0x167, 0x173, 0x183, 0x193, 0x1b7]:
        bad = bytearray(source)
        bad[pos] ^= 1
        try:
            compare_cfg(bytes(bad), target, rows)
        except (AssertionError, ValueError):
            continue
        raise AssertionError(pos)
    record = dict(start=START, end=END, source_length=len(source), target_length=len(target),
                  source_body_sha256=sha(source), target_body_sha256=sha(target),
                  target_hex=target.hex(), status="unmatched-extent", fde=f,
                  target_fde=tf.hex(), source_fde=unwind.hex(), branches=branches,
                  references=refs, locations=locations, callers=callers,
                  drop_fc=[part.hex() for part in drop],
                  helper_extents={hex(k): hex(fdes[k]["end"]) for k in
                                  [*got.values(), 0x47172C0, 0x3ED2280, 0x46EC470]},
                  got={hex(k):hex(v) for k,v in got.items()})
    record["support"] = check_helpers(args.objects, rows, fdes, read)
    report = dict(target_sha256=DIGEST, records=[record])
    for name, data in [("bodies.bin", source), ("census.json", (json.dumps(report, indent=2)+"\n").encode())]:
        if args.generate:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha(data))
    print("RE-004 #115", DIGEST, "0x46aa570..0x46aa753 unmatched-extent 465 vs 483")
    print("106 paired instructions outside singleton blocks,", len(branches), "branches, 10 references")
    print("PASS 2 callers, 3 GOT, 2 locations, drop(0xfc), 7 corruptions")


if __name__ == "__main__":
    main()
