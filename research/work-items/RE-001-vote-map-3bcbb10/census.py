"""RE-001 #3906. L1Map conversions from owned vote trees in #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "collectors", HERE.parent / "RE-001-parallel-map-3c6d480/census.py")
collectors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collectors)
prior, base, par = collectors.prior, collectors.base, collectors.par
WINDOW_PREFIX = "node115-foundation-owned-vote-collector-"
P, R = par.PANIC, par.RESUME
GOT = {0x64e9258: 0x36f1bd0, 0x64e92d0: 0x36f5040, P: 0x1680cab, 0x64efa28: 0x5cad7b0}
CASES = {
    "empty": (0x3bcbb10, 360, 64, 0x3688f90, 0x368904c,
              [0x3dd56c0, 0x3d9af80, 0x387eff0, 0x4567f60, 0x64e9258,
               0x3d02c30, P, 0x3d006a0, R, P]),
    "payload": (0x3bcc840, 380, 96, 0x3689150, 0x3689229,
                [0x3dd7580, 0x3d98b40, 0x3884e60, 0x4562690, 0x436da00, 0x64e92d0,
                 0x3d048f0, P, 0x3d028f0, R, P]),
}
base.MATCHES = {v[0]: (v[1], 56) for v in CASES.values()}


def find(directory):
    files, matches = [], []
    for path in sorted(directory.glob("driver.state*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
        files.append(obj)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if (sym["st_size"] and sym.name.startswith("_RINvXC")
                    and "5L1Map" in sym.name and "9from_iter" in sym.name):
                assert "8BTreeMap" in sym.name and "12FromIterator" in sym.name
                matches.append((obj, sym))
    root, = matches
    return files, root


def inspect(directory, key, frames, read):
    a, size, stride, parent, pc, edges = CASES[key]
    assert frames[a]["end"] == a + size and parent <= pc <= frames[parent]["end"]-5
    caller = read(parent, pc+5-parent)
    assert list(collectors.md.disasm_lite(caller, parent))[-1] == (pc, 5, "call", hex(a))
    files, (obj, sym) = find(directory/(key+"-16"))
    sec = par.function(obj, sym)
    code, target = sec.data(), read(a, size)
    roles = ["spec_from_iter", "dedup_by", "9from_iter", "9shrink_to"]
    if key == "payload":
        roles.append("insertion_sort_shift_left")
    sort = len(roles)
    roles += ["driftsort_main", "8VecDeque", "panic_in_cleanup", "3vec3Vec",
              "_Unwind_Resume", "panic_in_cleanup"]
    expected = [(9 if d in GOT else 4, role, d) for role, d in zip(roles, edges, strict=True)]
    fields, names = prior.extract(obj, sec, expected, read)
    calls = [(x+n-a-4, n) for x, n, k, _ in collectors.md.disasm_lite(target, a) if k == "call"]
    assert calls == [(f["offset"], 6 if f["kind"] == 9 else 5) for f in fields]

    def accepts(buf):
        return prior.equal(a, buf, code, fields, edges)

    assert accepts(target) and not accepts(target[:-1]) and not accepts(target+b"\0")
    assert not accepts(read(a-1, size)) and not accepts(read(a+1, size))
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not accepts(bad)
    off = fields[sort]["offset"]
    bad = bytearray(target)
    struct.pack_into("<i", bad, off, GOT[edges[sort]]-a-off-4)
    assert not accepts(bad)
    helpers = []
    rels = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    for rel, name, dest in zip(rels, names, edges, strict=True):
        if dest in (P, R):
            continue
        ref = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        helpers.append(collectors.helper(files, obj, ref, name, GOT.get(dest, dest), frames, read))
    comparison = None
    if key == "payload":
        assert helpers[4]["start"] == 0x436da00 and helpers[4]["differences"] == []
        other_files, (other, fn) = find(directory/"tuple-16")
        change = par.function(other, fn)
        assert change.data() == code
        other_fields, _ = prior.extract(other, change, expected, read)
        assert other_fields == fields
        insertion = list(other.get_section_by_name(".rela"+change.name).iter_relocations())[4]
        ref = other.get_section_by_name(".symtab").get_symbol(insertion["r_info_sym"])
        name = ref.name or other.get_section(ref["st_shndx"]).name
        comparison = collectors.helper(other_files, other, ref, name, 0x436da00, frames, read)
        assert comparison["lengths"] == [432, 466]
        print("tuple collector equal, insertion lengths", comparison["lengths"])
    _, control = find(directory/(key+"-8"))
    alt = par.function(*control).data()
    assert len(alt) != size
    raw, outside = sum(x == y for x, y in zip(code, target)), size-4*len(fields)
    print(key, hex(a), raw, "/", size, "outside", outside, "control", len(alt), prior.sha(alt))
    print("helpers", [(hex(h["start"]), h["lengths"], h.get("differences")) for h in helpers])
    return code, dict(start=a, end=a+size, stride=stride, frame=frames[a], caller=parent,
                      site=pc, call=caller[-5:].hex(), raw_target=target.hex(), raw_equal=raw,
                      outside=outside, target_body_sha256=prior.sha(target),
                      source_body_sha256=prior.sha(code), symbol=sym.name, relocations=fields,
                      symbols=names, destinations=edges, control=alt.hex(), helpers=helpers, tuple_control=comparison,
                      unwind=base.unwind(obj, sym, frames[a], read))


def build_delta(records, bodies_sha, census_sha):
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    windows = []
    seen_starts = set()
    for i, row in enumerate(records):
        a, end = row["start"], row["end"]
        if a in seen_starts:
            raise ValueError('duplicate window start %#x' % a)
        seen_starts.add(a)
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), target="node115", component="foundation",
            label=f"L1Map::from_iter from BTreeMap, {row['stride']}-byte rows (representative layout, {hex(a)})",
            start=a, end=end, target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"], length=end-a,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 L1Map vote tree conversion",
            boundary_basis="Complete FDE and STT_FUNC with caller, PC-relative fields, CFI and LSDA",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})
def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert len({p.resolve() for p in args.builds}) == 2
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert prior.sha(image) == base.SHA
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    text = elf.get_section_by_name(".text")
    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    dyn = {r["r_offset"]: r for name in (".rela.dyn", ".rela.plt")
           for r in elf.get_section_by_name(name).iter_relocations()}
    for slot, addr in GOT.items():
        r = dyn[slot]
        assert (r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, addr)
        print("RELATIVE", hex(slot), hex(addr))
    for slot, name in [(0x64dfb50, "memcmp"), (0x64ee178, "_Unwind_Resume")]:
        r = dyn[slot]
        assert r["r_info_type"] == (7 if slot == 0x64ee178 else 6) and r["r_addend"] == 0
        assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name
    assert read(R, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-R-6)
    print("Python", sys.version.split()[0], "capstone", collectors.capstone.__version__, "pyelftools", collectors.elftools.__version__)
    rows, blob = [], bytearray()
    for key, (a, _, _, parent, _, _) in CASES.items():
        for addr in (a, parent):
            assert text["sh_addr"] <= addr < frames[addr]["end"] <= text["sh_addr"]+text.data_size
        code, row = inspect(args.builds[0], key, frames, read)
        assert inspect(args.builds[1], key, frames, read) == (code, row)
        row["source_offset"] = len(blob)
        rows.append(row)
        blob.extend(code)
    doc = dict(target_sha256=base.SHA, records=rows, got=GOT)
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, prior.sha(data))
    print(len(blob), "bytes, raw", sum(r["raw_equal"] for r in rows),
          "outside", sum(r["outside"] for r in rows))
    print(base.SHA, "two builds, lengths, flips, shifts and sort slot redirects passed")


if __name__ == "__main__":
    main()
