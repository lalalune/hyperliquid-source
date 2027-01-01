"""RE-001 #3906. In-place row projections. MIT."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT/"research/work-items/RE-001-node115-l1map-vector-entries/census.py"
spec = importlib.util.spec_from_file_location("vectors", PRIOR)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
c, require = a.c, a.require
WINDOW_PREFIX = "node115-foundation-compact-map-rows-"
MEMBERS, CMP, GROW = 0x3d72660, 0x64dfb50, 0x43bd910
TARGETS = {0x3d5ca30: (0x422d420, 0x422d5b6, "words"), 0x3d5d140: (0x422c960, 0x422cb1a, "reals"),
           MEMBERS: (0x422d420, 0x422d606, "members")}
RANGES = [(0x3d5ca30, 461, "Vec in-place projection, 20-byte key and u64 from 48-byte row"),
          (0x3d5d140, 477, "Vec in-place projection, 20-byte key and f64 from 48-byte row"),
          (MEMBERS, 812, "Vec collect u64 payloads after BTreeSet membership filter on projected keys")]
REALLOC, ERROR = 0x64df588, 0x64df490


def build(d, tests=False, owned=False):
    d.mkdir()
    for file in ("rows.rs", "jem.rs"):
        (d/file).write_bytes((HERE/file).read_bytes())
    args = a.v.RUST + ["--crate-name=projection", "rows.rs"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
    if owned:
        args += ["--cfg", "owned"]
    subprocess.run(args+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                         "-Clinker=true", "-o", "libproject.so"], cwd=d, check=True)
    funcs = {}
    for path in sorted(d.glob("libproject.projection.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                if "from_iter_in_place" in s.name or "SpecFromIterNested" in s.name or s.name in ("words", "reals", "members", "fused"):
                    funcs[s.name] = c.read_symbol(elf, tab, s)
    results = {}
    for va, (_, _, wrapper) in TARGETS.items():
        if owned and va == MEMBERS:
            wrapper = "fused"
        edge, = funcs[wrapper][2]
        require(edge[1:3] == (4, -4) and ("SpecFromIterNested" if va == MEMBERS else "from_iter_in_place") in edge[3], "wrapper edge")
        results[va] = funcs[edge[3]]
    return results


def unwind(im, row, cie, fde, lsda):
    va = row["start"]
    n = row["end"] - va
    ci, fd = bytearray(cie), bytearray(fde)
    require(len(ci) == 32 and ci[19:23] == bytes(4) and len(fd) == (84 if va == MEMBERS else 80), "unwind sizes")
    require(fd[8:21] == struct.pack("<IIBi", 0, n, 4, 0), "unplaced FDE")
    struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], va-row["fde"]-8)
    struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
    node = c.frame(im.blob, im.offset(row["fde"]))
    require(c.frame(im.blob, im.offset(row["cie"])) == ci, "placed CIE")
    print("frame", hex(va), len(node), len(fd), node==fd, lsda.hex(), flush=True)
    require(node == fd, "placed FDE")
    p = im.offset(row["lsda"])
    require(len(lsda) == 16 and lsda == im.blob[p:p+16], "LSDA")
    require(lsda[:4] == bytes.fromhex("ffff010b"), "LSDA header")
    pos, sites = 4, []
    while pos < 15:
        site = []
        for _ in range(4):
            v, pos = c.uleb(lsda, pos, 15)
            site.append(v)
        sites.append(site)
    expected = [[675, 29, 774, 0], [704, 108, 0, 0]] if va == MEMBERS else [[n-98, 14, n-30, 0], [n-84, 84, 0, 0]]
    require(pos == 15 and sites == expected, "cleanup")
    print("CIE FDE LSDA", len(ci), len(fd), len(lsda), sites)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), target_fde=node.hex(), lsda=lsda.hex(), sites=sites)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, (row, (addr, size, label)) in enumerate(zip(records, RANGES, strict=True)):
        require((row["start"], row["end"]) == (addr, addr+size), "range")
        require(isinstance(row["source_offset"], int) and not isinstance(row["source_offset"], bool) and row["source_offset"] >= 0, "source offset")
        w = dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation", dependency="rust-alloc",
                 label=label, start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                 source_kind="sysroot rust-alloc rebuild",
                 source=dict(path=body, offset=row["source_offset"], length=size, encoding="binary",
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE and STT_FUNC with caller xrefs, CFI and LSDA checked",
                 evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(w)
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for p in [HERE/"rows.rs", HERE/"jem.rs", PRIOR, a.PRIOR, a.v.ring.COMMON]:
        print(p.relative_to(ROOT), c.digest(p.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    callers = {}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va, (caller, site, wrapper) in TARGETS.items():
        p = im.offset(caller)
        size = rows[caller]["end"] - caller
        ins = list(cs.disasm(im.blob[p:p+size], caller))
        require(sum(i.size for i in ins) == size, "caller decode")
        sites = {hex(i.address): i.bytes.hex() for i in ins if i.mnemonic == "call" and i.op_str == hex(va)}
        print("caller", hex(caller), hex(va), sites)
        require(list(sites) == [hex(site)], "reader and helpers")
        callers[hex(va)] = dict(frame=rows[caller], sites=sites)
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        slots = {REALLOC: c.RELATIVE[REALLOC], ERROR: c.RELATIVE[ERROR], a.FREE: c.RELATIVE[a.FREE], 0x64efa28: c.RELATIVE[0x64efa28]}
        slots.update({k: c.RELATIVE[k] for k in (0x64df480, 0x64df498)})
        mem, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == CMP]
        require(mem["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(
            mem["r_info_sym"]).name == "memcmp", "memcmp import")
        require(GROW in rows, "growth FDE")
        require({r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_info_type"] == 8 and r["r_offset"] in slots} == slots, "relative slots")
        p = im.offset(a.RESUME)
        require(im.blob[p:p+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-a.RESUME-6), "resume stub")
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(r["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
            r["r_info_sym"]).name == "_Unwind_Resume", "resume import")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        funcs = build(Path(tmp)/"a", tests=True)
        require(funcs == build(Path(tmp)/"b"), "clean rebuild")
        control = build(Path(tmp)/"control", owned=True)
    records, bodies, controls = [], bytearray(), {}
    roles = ("_rjem_realloc", "handle_alloc_error", "_rjem_sdallocx", "_rjem_sdallocx", "_Unwind_Resume")
    targets = [REALLOC, ERROR, a.FREE, a.FREE, a.RESUME]
    for va, size, _ in RANGES:
        func = funcs[va]
        fields = []
        distances = (107, 88, 72, 12, 4)
        if va == MEMBERS:
            distances = (665, 511, 297, 112, 42, 12, 4)
            roles = ("memcmp", "_rjem_malloc", "memcmp", "do_reserve_and_handle",
                     "handle_error", "_rjem_sdallocx", "_Unwind_Resume")
            targets = [CMP, 0x64df480, CMP, GROW, 0x64df498, a.FREE, a.RESUME]
        for distance, role, dest, op in zip(distances, roles, targets, func[2], strict=True):
            require(role in op[3], "symbol")
            fields.append((size-distance, 4 if dest in (a.RESUME, GROW) else 9, -4, op[3], dest))
        record = a.v.compare_body(im, rows, va, func, fields, unwind)
        require(len(func[1]) == size and record["same_shape"] == [hex(va)], "unique complete body")
        record["source_offset"] = len(bodies)
        bodies.extend(func[1])
        records.append(record)
        alt = control[va]
        require(len(alt[1]) != size, "alternate extent")
        print("filter_map" if va == MEMBERS else "non-Copy", hex(va), len(alt[1]))
        controls[hex(va)] = dict(symbol=alt[0], source=alt[1].hex(), ops=alt[2])
    doc = dict(target_sha256=c.TARGET, records=records, slots=slots, callers=callers, controls=controls)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
