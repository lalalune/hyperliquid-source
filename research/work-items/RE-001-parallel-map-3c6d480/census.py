"""RE-001 #3906. Eight independent complete L1Map collectors in Linux x86-64 node #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "parallel", HERE.parent / "RE-001-parallel-nested-3c6e0e0/census.py")
par = importlib.util.module_from_spec(spec)
spec.loader.exec_module(par)
base, prior = par.nested, par.prior
WINDOW_PREFIX = "node115-foundation-parallel-map-"
P, R, FREE = par.PANIC, par.RESUME, 0x64df4a0
# Body, size, LSDA bytes, stride, caller and site, followed by ordered PLT/GOT targets.
CASES = {
    "flag": (0x3c6d480, 412, 32, 22, 0x3698ee0, 0x369901b,
             [0x3d9dda0, 0x3d9b280, 0x3881c40, 0x4563bc0, 0x436d780, 0x64e9170, FREE, R]),
    "tree": (0x3c6d620, 389, 64, 40, 0x446c200, 0x446d87c,
             [0x3d9c4b0, 0x3d98e30, 0x38842b0, 0x456a3b0, 0x4373a00, 0x64e93e8,
              0x3d02f50, P, 0x3d00950, P, 0x4530940, R, P]),
    "spot": (0x3c6d7b0, 394, 32, 20, 0x3bf6520, 0x3bf6560,
             [0x3d9e390, 0x3d99ff0, 0x387b1e0, 0x4564ba0, 0x436c070, 0x64e9030, FREE, R]),
    "funding": (0x3c6d940, 379, 56, 104, 0x44770f0, 0x4477171,
                [0x3d9cb20, 0x3d992b0, 0x387b6d0, 0x4566c00, 0x436fbd0, 0x64e91f8,
                 0x3d07d10, R, 0x3d06720, R, 0x4533700, R, P]),
    "pair": (0x3c6dac0, 379, 60, 64, 0x3bf2be0, 0x3bf2f7b,
             [0x3d9c7d0, 0x3d99c40, 0x3883ca0, 0x4566680, 0x4376140, 0x64e9070,
              0x3d02890, P, 0x3d00480, R, 0x4530780, R, P]),
    "rank": (0x3c6dc40, 389, 32, 56, 0x44dcd90, 0x44dce06,
             [0x3d9e0b0, 0x3d9b730, 0x3889e10, 0x45676d0, 0x43751a0, 0x64e9460, FREE, R]),
    "words": (0x3c6ddd0, 394, 32, 40, 0x3bf4430, 0x3bf467e,
              [0x3d9d170, 0x3d9b8d0, 0x388e630, 0x4562de0, 0x4371cb0, 0x64e9250, FREE, R]),
    "deficit": (0x3c6df60, 383, 56, 48, 0x4479a20, 0x4479be8,
                [0x3d9bdf0, 0x3d9b560, 0x388d9c0, 0x4566240, 0x436cfe0, 0x64e90a0,
                 0x3cf8840, R, 0x3cf37b0, R, 0x452dac0, R, P]),
}
GOT = {0x64e9170: 0x36ec7a0, 0x64e93e8: 0x36fd080, 0x64e9030: 0x36e5210,
       0x64e91f8: 0x36eff20, 0x64e9070: 0x36e66c0, 0x64e9460: 0x37002a0,
       0x64e9250: 0x36f11f0, 0x64e90a0: 0x36e7a90, FREE: 0x635de30,
       P: 0x1680cab, 0x64efa28: 0x5cad7b0}
base.MATCHES = {v[0]: v[1:3] for v in CASES.values()}
ROLES = ["ParallelExtend", "dedup_by", "9from_iter", "9shrink_to",
         "insertion_sort_shift_left", "driftsort_main"]
EXTERNAL = {P: "panic_in_cleanup", R: "_Unwind_Resume", FREE: "_rjem_sdallocx"}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def helper(files, obj, ref, name, addr, frames, read):
    unit, fn = par.resolve(files, obj, ref, name)
    sec = par.function(unit, fn)
    code = sec.data()
    size = frames[addr]["end"] - addr
    target = read(addr, size)
    result = dict(start=addr, symbol=fn.name, lengths=[len(code), size],
                  hashes=[prior.sha(code), prior.sha(target)])
    if len(code) == size:
        rel = unit.get_section_by_name(".rela" + sec.name)
        fields = []
        mask = set()
        for r in rel.iter_relocations() if rel else []:
            i = r["r_offset"]
            if not (r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4):
                raise AssertionError()
            if not (code[i:i+4] == bytes(4)):
                raise AssertionError()
            mask.update(range(i, i+4))
            fields.append([i, r["r_info_type"], prior.rel(target, i, addr)+4])
        diff = [i for i in range(size) if i not in mask and target[i] != code[i]]
        result.update(raw_equal=sum(x == y for x, y in zip(target, code)),
                      fields=fields, differences=diff)
    return result


def inspect(folder, key, frames, read, variant=None):
    a, size, _, stride, parent, pc, edges = CASES[key]
    frame = frames[a]
    if not (frame["end"] == a + size and parent <= pc < frames[parent]["end"]-4):
        raise AssertionError()
    caller = read(parent, pc+5-parent)
    ins = list(md.disasm_lite(caller, parent))[-1]
    if not (ins == (pc, 5, "call", hex(a))):
        raise AssertionError()
    files, (obj, sym) = par.units(folder/(variant or key))
    sec = par.function(obj, sym)
    code, target = sec.data(), read(a, size)
    roles = ROLES + [EXTERNAL.get(dest, "8VecDeque" if i == 6 else "3vec3Vec")
                     for i, dest in enumerate(edges[6:], 6)]
    expected = [(9 if d in GOT else 4, role, d) for role, d in zip(roles, edges, strict=True)]
    fields, names = prior.extract(obj, sec, expected, read)
    calls = [pc+n-4-a for pc, n, op, _ in md.disasm_lite(target, a) if op == "call"]
    if not (calls == [f["offset"] for f in fields]):
        raise AssertionError()
    for field in fields:
        off = field["offset"]
        if not (target[off-2:off] == b"\xff\x15" if field["kind"] == 9 else target[off-1] == 232):
            raise AssertionError()

    def accepts(buf):
        return prior.equal(a, buf, code, fields, edges)

    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b"\0")):
        raise AssertionError()
    if not (not accepts(read(a-1, size)) and not accepts(read(a+1, size))):
        raise AssertionError()
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    off = fields[5]["offset"]
    bad = bytearray(target)
    struct.pack_into("<i", bad, off, GOT[edges[5]]-a-off-4)
    if not (not accepts(bad)):
        raise AssertionError()
    results = []
    calls = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    for r, name, d in zip(calls, names, edges, strict=True):
        if d in EXTERNAL:
            continue
        ref = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        results.append(helper(files, obj, ref, name, GOT.get(d, d), frames, read))
    raw = sum(x == y for x, y in zip(code, target))
    outside = size - 4*len(fields)
    print(key, hex(a), raw, "/", size, "outside", outside, "caller", hex(pc))
    print("helpers source/target and unmasked differences",
          " ".join("%x:%d/%d:%s" % (h["start"], *h["lengths"],
                   len(h["differences"]) if "differences" in h else "-") for h in results))
    return code, dict(start=a, end=a+size, stride=stride, frame=frame, caller=parent, site=pc,
                      call=caller[-5:].hex(), raw_target=target.hex(), raw_equal=raw, outside=outside,
                      target_body_sha256=prior.sha(target), source_body_sha256=prior.sha(code),
                      symbol=sym.name, relocations=fields, symbols=names, destinations=edges,
                      helpers=results, unwind=base.unwind(obj, sym, frame, read))


def build_delta(records, bodies_sha, census_sha):
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    windows = []
    for i, row in enumerate(records):
        a, end = row["start"], row["end"]
        # Independently registered by map-builder22 and risk-deficit-rows.
        if a in (0x3c6d480, 0x3c6df60):
            continue
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), target="node115", component="foundation",
            label=f"L1Map::from_par_iter, {row['stride']}-byte rows (representative layout, {hex(a)})",
            start=a, end=end, target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"], length=end-a,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 L1Map parallel collection with Rayon",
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
    if not (len({p.resolve() for p in args.builds}) == 2):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (prior.sha(image) == base.SHA):
        raise AssertionError()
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
        if not ((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, addr)):
            raise AssertionError()
        print("RELATIVE", hex(slot), hex(addr))
    for slot, name in [(0x64dfb50, "memcmp"), (0x64ee178, "_Unwind_Resume")]:
        r = dyn[slot]
        if not (r["r_info_type"] == (7 if slot == 0x64ee178 else 6) and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
            raise AssertionError()
    if not (read(R, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-R-6)):
        raise AssertionError()
    print("Python", sys.version.split()[0], "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    rows, blob = [], bytearray()
    for key, (a, _, _, _, parent, _, _) in CASES.items():
        for addr in (a, parent):
            if not (text["sh_addr"] <= addr < frames[addr]["end"] <= text["sh_addr"]+text.data_size):
                raise AssertionError()
        code, row = inspect(args.builds[0], key, frames, read)
        if not (inspect(args.builds[1], key, frames, read) == (code, row)):
            raise AssertionError()
        row["source_offset"] = len(blob)
        rows.append(row)
        blob.extend(code)
    if not (len(set(r["source_body_sha256"] for r in rows)) == len(rows)):
        raise AssertionError()
    # Same 22-byte row stride, distinct validity constraints for the two final bytes.
    alt, model = inspect(args.builds[0], "flag", frames, read, "bools")
    if not (inspect(args.builds[1], "flag", frames, read, "bools") == (alt, model)):
        raise AssertionError()
    if not (alt == blob[:len(alt)] and len(alt) == 412):
        raise AssertionError()
    if not (rows[0]["helpers"][2]["differences"] == [164, 165]):
        raise AssertionError()
    tree = model["helpers"][2]
    if not (tree["start"] == 0x3881c40 and tree["differences"] == []):
        raise AssertionError()
    print("Boolean control, supporting BTreeMap", json.dumps(tree, sort_keys=True))
    controls = []
    for folder in args.builds:
        _, (obj, sym) = par.units(folder/"plain")
        sec = par.function(obj, sym)
        raw = sec.data()
        pair, = [r for r in rows if r["start"] == CASES["pair"][0]]
        if not (len(raw) == pair["end"]-pair["start"]):
            raise AssertionError()
        good = blob[pair["source_offset"]:pair["source_offset"]+len(raw)]
        diff = [i for i in range(len(raw)) if good[i] != raw[i]]
        rels = list(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
        if not (rels[7]["r_info_type"] == 4 and pair["relocations"][7]["kind"] == 9):
            raise AssertionError()
        if not (diff == [323, 324, 325, 326]):
            raise AssertionError()
        mask = {i for r in rels for i in range(r["r_offset"], r["r_offset"]+4)}
        target = bytes.fromhex(pair["raw_target"])
        if not ([i for i in range(len(raw)) if i not in mask and raw[i] != target[i]] == diff):
            raise AssertionError()
        bad_symbol = obj.get_section_by_name(".symtab").get_symbol(rels[7]["r_info_sym"])
        if not (bad_symbol.name == "_Unwind_Resume"):
            raise AssertionError()
        print("plain Vec", len(raw), "object differences", diff, "cleanup call", rels[7]["r_offset"])
        if not (not prior.equal(pair["start"], bytes.fromhex(pair["raw_target"]), raw,
                               pair["relocations"], pair["destinations"])):
            raise AssertionError()
        controls.append(dict(body=raw.hex(), symbol=sym.name, differences=diff,
                             fields=[[r["r_offset"], r["r_info_type"], r["r_addend"]] for r in rels]))
    if not (controls[0] == controls[1]):
        raise AssertionError()
    doc = dict(target_sha256=base.SHA, records=rows, got=GOT, plain=controls[0])
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        if not ((HERE/name).read_bytes() == data):
            raise AssertionError()
        print(name, prior.sha(data))
    print(len(blob), "bytes, raw", sum(r["raw_equal"] for r in rows),
          "outside", sum(r["outside"] for r in rows))
    print(base.SHA, "two builds, lengths, flips, shifts and sort slot redirects passed")


if __name__ == "__main__":
    main()
