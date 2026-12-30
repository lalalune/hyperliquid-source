"""RE-001 #3906. Static leverage retain, node #115. MIT."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT/"research/work-items" / "RE-001-node115-l1map-vector-entries/census.py"
spec = importlib.util.spec_from_file_location("vectors", PRIOR)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
c, require = a.c, a.require
WINDOW_PREFIX = "node115-foundation-leverage-retain-"
SPOT = ROOT/"research/work-items/RE-001-node115-l1map-spot-retain/spot.rs"
ASSETS = ROOT/"research/work-items/RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs"
ROOT_VA, RING, TREE, COLLECT, STEP = 0x3cea900, 0x454f450, 0x38789d0, 0x3db0ea0, 0x390eca0
PRED = 0x448b970
RANGES = [(ROOT_VA, 934, "L1Map retain nondefault leverage entries and demote below 32")]
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/vec_deque/mod.rs"
MESSAGE = b"assertion failed: i < self.len()"
LOCATION = struct.pack("<QQII", 0, len(PATH), 971, 9)
PANIC, CLEAN = 0x64df730, 0x64df4c0
# Each role in a root relocation is bound to the definition from this build.
FIELDS = {
    ROOT_VA: [(163, RING), (311, COLLECT), (391, STEP), (551, TREE),
              (694, COLLECT), (855, STEP), (930, a.RESUME)],
    RING: [(142, PRED), (347, PRED), (650, 0x457ee0), (657, 0x648f380), (668, PANIC)],
    PRED: [(40, 0x420adb0)],
    TREE: [(229, 0x420adb0), (563, 0x35b5fe0)],
    COLLECT: [(54, 0x64df498), (76, 0x64df480), (279, STEP), (487, STEP),
              (555, 0x43bd910), (597, STEP), (613, CLEAN), (647, STEP),
              (663, CLEAN), (697, a.FREE), (705, a.RESUME), (727, STEP),
              (743, a.RESUME), (749, CLEAN)],
}
ROLES = {PRED: "is_default", ROOT_VA: "6retain17", RING: "10retain_mut17", TREE: "ExtractIf",
         COLLECT: "SpecFromIter", STEP: "10dying_next"}
EXTERNAL = {0x420adb0: "perp_default_leverage", 0x35b5fe0: "remove_kv_tracking", 0x43bd910: "do_reserve_and_handle",
            a.RESUME: "_Unwind_Resume", CLEAN: "panic_in_cleanup", PANIC: "5panic",
            0x64df498: "handle_error", 0x64df480: "_rjem_malloc", a.FREE: "_rjem_sdallocx"}


def ring_data(elf, tab, ops):
    message, location = [tab.get_symbol_by_name(op[3])[0] for op in ops[:2]]
    sections = [elf.get_section(s["st_shndx"]) for s in (message, location)]
    require(not message["st_value"] and not location["st_value"], "local offsets")
    require([section.data() for section in sections] == [MESSAGE, LOCATION], "assertion data")
    rel, = elf.get_section_by_name(".rela"+sections[1].name).iter_relocations()
    require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0, 1, 0), "path ABS64")
    sym = tab.get_symbol(rel["r_info_sym"])
    require(not sym["st_value"] and elf.get_section(sym["st_shndx"]).data()[:len(PATH)] == PATH, "path")


def build(d, outlined, tail=False, tests=False):
    d.mkdir()
    base = SPOT.read_text(encoding="utf-8")
    methods = base[base.index("impl<K:"):base.index("#[unsafe(no_mangle)]")]
    (d/"entry.rs").write_text((HERE/"leverage.rs").read_text(encoding="utf-8").replace("// MAP_METHODS", methods), encoding="utf-8")
    (d/"meta.rs").write_text(ASSETS.read_text(encoding="utf-8").replace("pub enum Leverage", "#[derive(PartialEq)]\npub enum Leverage"), encoding="utf-8")
    (d/"l1_map.rs").write_bytes(a.BASE.read_bytes())
    (d/"jem.rs").write_text((a.CLEAN/"cleanup.rs").read_text(encoding="utf-8").split("mod jem {\n")[1].split("\n}\n")[0], encoding="utf-8")
    args = a.v.RUST + ["--crate-name=entry", "entry.rs"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
    if outlined:
        args += ["--cfg", "outlined"]
    if tail:
        args += ["--cfg", "tail"]
    subprocess.run(args+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                         "-Clinker=true", "-o", "libentry.so"], cwd=d, check=True)
    funcs = {}
    for p in sorted(d.glob("libentry.entry.*rcgu.o")):
        with p.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                for addr, role in ROLES.items():
                    if role not in s.name or (addr == COLLECT and "vec..Vec" not in s.name):
                        continue
                    require(addr not in funcs, "ambiguous symbol")
                    funcs[addr] = c.read_symbol(elf, tab, s)
                    if addr == RING and outlined:
                        ring_data(elf, tab, funcs[addr][2][2:])
    require(funcs.keys() == ROLES.keys(), "missing definition")
    return funcs


def frame(im, row, cie, fde, table):
    addr = row["start"]
    ci, fd = bytearray(cie), bytearray(fde)
    tc, tf = [c.frame(im.blob, im.offset(row[k])) for k in ("cie", "fde")]
    require(fd[8:16] == struct.pack("<II", 0, row["end"]-addr), "frame range")
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], addr-row["fde"]-8)
    if row["lsda"]:
        require(ci[19:23] == bytes(4) and fd[16:21] == bytes([4, 0, 0, 0, 0]), "unwind fields")
        struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
        struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
        pos = im.offset(row["lsda"])
        require(len(table) == {ROOT_VA: 32, COLLECT: 64}[addr]
                and table == im.blob[pos:pos+len(table)], "LSDA")
    else:
        require(not table and fd[16] == 0, "unexpected LSDA")
    extra = len(fd)-len(tf)
    require(ci == tc and abs(extra) in (0, 4) and fd[4:]+bytes(max(-extra, 0)) == tf[4:]+bytes(max(extra, 0)), "CFI after placement")
    print("frame", hex(addr), len(tc), len(tf), "additional object padding", extra, "LSDA", len(table))
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), target_cie=tc.hex(), target_fde=tf.hex(),
                extra_nops=extra, lsda=table.hex())


def compare(im, rows, funcs, addr):
    fields = []
    for (off, dest), op in zip(FIELDS[addr], funcs[addr][2], strict=True):
        kind = 2 if dest in (0x457ee0, 0x648f380) else 9 if dest >= 0x64df480 else 4
        if dest in funcs:
            require(op[3] == funcs[dest][0], "definition binding")
        elif kind != 2:
            require(EXTERNAL[dest] in op[3], "external role")
        fields.append((off, kind, -4, op[3], dest))
    record = a.v.compare_body(im, rows, addr, funcs[addr], fields, frame)
    if addr == ROOT_VA:
        require(record["same_shape"] == [hex(addr)], "unique FDE")
    return record


def target_data(im):
    for addr, data in [(0x457ee0, MESSAGE), (0x648f380, LOCATION), (0x44f0e9, PATH)]:
        p = im.offset(addr)
        require(im.blob[p:p+len(data)] == data, "target data")
    slots = {0x648f380: 0x44f0e9, PANIC: 0x1680e60, CLEAN: 0x1680cab,
             **{k: c.RELATIVE[k] for k in (0x64efa28, 0x64df480, 0x64df498, a.FREE)}}
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_offset"] in slots}
        require(rels == slots, "relative slots")
        p = im.offset(a.RESUME)
        require(im.blob[p:p+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-a.RESUME-6), "resume thunk")
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(r["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
            r["r_info_sym"]).name == "_Unwind_Resume", "resume")
    return dict(relative=slots, message=MESSAGE.decode(), location=LOCATION.hex(), path=PATH.decode())


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, (row, (addr, size, label)) in enumerate(zip(records, RANGES, strict=True)):
        require((row["start"], row["end"]) == (addr, addr+size), "range")
        w = dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation",
                 label=label, start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                 source_kind="Rust L1Map retain with leverage comparison",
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
    for path in [HERE/"leverage.rs", SPOT, ASSETS, a.BASE, a.CLEAN/"cleanup.rs", PRIOR, a.PRIOR, a.v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    data = target_data(im)
    start, end = 0x3ec0880, 0x3ec09e7
    p = im.offset(start)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
    call = decoded[0x3ec08df]
    require(rows[start]["end"] == end and sum(i.size for i in decoded.values()) == end-start
            and call.mnemonic == "call" and call.op_str == hex(ROOT_VA), "asset caller")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        def pair(label, outlined):
            one = build(Path(tmp)/(label+"1"), outlined, tests=outlined)
            require(one == build(Path(tmp)/(label+"2"), outlined), "clean rebuild")
            return one
        ring = pair("ring", True)
        tree = pair("tree", False)
        tail = build(Path(tmp)/"tail", False, tail=True)
    records = [compare(im, rows, ring, ROOT_VA)]
    records[0]["source_offset"] = 0
    bodies = ring[ROOT_VA][1]
    require(bodies == tree[ROOT_VA][1] == tail[ROOT_VA][1], "outer text")
    helpers = [compare(im, rows, ring, addr) for addr in (RING, PRED, COLLECT)]
    helpers.extend(compare(im, rows, tree, addr) for addr in (ROOT_VA, TREE, PRED))
    gaps = {
        "outlined": a.helper_check(im, rows, {k: ring[k][:3] for k in [TREE, STEP]}),
        "ordinary": a.helper_check(im, rows, {k: tree[k][:3] for k in [RING, STEP]}),
    }
    negative = {}
    for addr in [PRED, TREE]:
        obj, ctrl = tree[addr][1], tail[addr][1]
        diffs = [i for i, (x, y) in enumerate(zip(obj, ctrl)) if x != y]
        print("tail", hex(addr), len(ctrl), diffs[:20])
        require(len(obj) == len(ctrl) and len(diffs) == 1, "predicate sensitivity")
        negative[hex(addr)] = dict(symbol=tail[addr][0], body=ctrl.hex(), ops=tail[addr][2], changes=diffs)
    doc = dict(target_sha256=c.TARGET, records=records, helpers=helpers, gaps=gaps, controls=negative, data=data,
               caller=dict(row=rows[start], site=call.address, call=call.bytes.hex()))
    for path, blob in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "archive "+path.name)


if __name__ == "__main__":
    main()
