"""RE-001 #3906. Static spot retain and compact path, node #115. MIT."""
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
PRIOR = HERE.parent / "RE-001-node115-l1map-vector-entries/census.py"
spec = importlib.util.spec_from_file_location("vectors", PRIOR)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
c, require = a.c, a.require
WINDOW_PREFIX = "node115-foundation-spot-retain-"
ROOT_VA, RING, TREE, COLLECT, STEP = 0x3ce9c80, 0x454f6f0, 0x38777b0, 0x3dbe740, 0x3905a40
RANGES = [(ROOT_VA, 933, "L1Map retain nonzero spot rows and demote below 32"),
          (RING, 381, "VecDeque retain_mut for 32-byte spot rows")]
PATH = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/vec_deque/mod.rs"
MESSAGE = b"assertion failed: i < self.len()"
LOCATION = struct.pack("<QQII", 0, len(PATH), 971, 9)
PANIC, CLEAN = 0x64df730, 0x64df4c0
# Each role in a root relocation is bound to the definition from this build.
FIELDS = {
    ROOT_VA: [(144, RING), (313, COLLECT), (391, STEP), (551, TREE),
              (715, COLLECT), (855, STEP), (929, a.RESUME)],
    RING: [(359, 0x457ee0), (366, 0x648f380), (377, PANIC)],
    TREE: [(378, 0x35ba660)],
    COLLECT: [(64, 0x64df498), (86, 0x64df480), (295, STEP), (423, STEP),
              (494, 0x43bd910), (536, STEP), (552, CLEAN), (599, STEP),
              (637, a.FREE), (645, a.RESUME), (651, CLEAN), (679, STEP),
              (695, a.RESUME), (701, CLEAN)],
}
ROLES = {ROOT_VA: "6retain17", RING: "10retain_mut17", TREE: "ExtractIf",
         COLLECT: "SpecFromIter", STEP: "10dying_next"}
EXTERNAL = {0x35ba660: "remove_kv_tracking", 0x43bd910: "do_reserve_and_handle",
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


def build(d, tail=False, tests=False):
    d.mkdir()
    (d/"entry.rs").write_bytes((HERE/"spot.rs").read_bytes())
    (d/"l1_map.rs").write_bytes(a.BASE.read_bytes())
    (d/"jem.rs").write_text((a.CLEAN/"cleanup.rs").read_text().split("mod jem {\n")[1].split("\n}\n")[0])
    args = a.v.RUST + ["--crate-name=entry", "entry.rs"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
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
                    if addr == RING:
                        ring_data(elf, tab, funcs[addr][2])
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
    require(ci == tc and extra in (0, 4) and fd[4:] == tf[4:]+bytes(extra), "CFI after placement")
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
    if addr in (ROOT_VA, RING):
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
        require(bool(bodies_sha) and bool(census_sha), "empty evidence sha")
        w = dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation",
                 label=label, start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                 source_kind="Rust L1Map retain with observed spot predicate" if addr == ROOT_VA else "sysroot rust-alloc rebuild",
                 source=dict(path=body, offset=row["source_offset"], length=size, encoding="binary",
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE and STT_FUNC with caller xrefs, CFI and LSDA checked",
                 evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if addr == RING:
            w["dependency"] = "rust-alloc"
        windows.append(w)
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"spot.rs", a.BASE, a.CLEAN/"cleanup.rs", PRIOR, a.PRIOR, a.v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    data = target_data(im)
    start, end = 0x3914f90, 0x391525a
    p = im.offset(start)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
    call = decoded[0x391501b]
    require(rows[start]["end"] == end and sum(i.size for i in decoded.values()) == end-start
            and call.mnemonic == "call" and call.op_str == hex(ROOT_VA), "spot caller")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        funcs = build(Path(tmp)/"a", tests=True)
        require(funcs == build(Path(tmp)/"b"), "independent clean build")
        controls = build(Path(tmp)/"tail", tail=True)
    bodies, records = bytearray(), []
    for addr, _, _ in RANGES:
        record = compare(im, rows, funcs, addr)
        record["source_offset"] = len(bodies)
        records.append(record)
        bodies.extend(funcs[addr][1])
    helpers = [compare(im, rows, funcs, addr) for addr in (TREE, COLLECT)]
    step = a.helper_check(im, rows, {STEP: funcs[STEP][:3]})
    negative = {}
    for addr in [ROOT_VA, RING, TREE]:
        obj, ctrl = funcs[addr][1], controls[addr][1]
        diffs = [i for i, (x, y) in enumerate(zip(obj, ctrl)) if x != y]
        print("tail", hex(addr), len(ctrl), diffs[:20])
        require(len(obj) == len(ctrl) and diffs == {ROOT_VA: [], RING: [42, 81, 187], TREE: [124]}[addr], "predicate sensitivity")
        negative[hex(addr)] = dict(symbol=controls[addr][0], body=ctrl.hex(), ops=controls[addr][2], changes=diffs)
    doc = dict(target_sha256=c.TARGET, records=records, helpers=helpers, step=step, controls=negative, data=data,
               caller=dict(row=rows[start], site=call.address, call=call.bytes.hex()))
    for path, blob in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, "archive "+path.name)


if __name__ == "__main__":
    main()
