"""RE-010 #3919. Exchange global vote tag 26 clone. MIT, static only."""
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMMON = HERE.parent/"RE-010-i3919-exchange-scan-map/census.py"
spec = importlib.util.spec_from_file_location("scan_comparison", COMMON)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
WINDOW_PREFIX = "node115-i3919-margin-clone-"
CLONE, TWIN = 0x2ce4120, 0x293a290
c.FIELDS[CLONE] = [(0x24, *c.ALLOC), (0x3f, *c.COPY), (0x5e, *c.ALLOC),
                   (0xda, *c.ERROR), (0xe8, *c.ERROR), (0x100, *c.FREE), (0x108, *c.RESUME)]


c.FIELDS[TWIN] = c.FIELDS[CLONE]
WORDS = 0x2323710
c.FIELDS[WORDS] = [(0x25, *c.ALLOC), (0xfc, *c.ERROR)]


def compile_clone(out, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "1", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe/"Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    found, vectors = [], []
    for p in sorted((out/"release/deps").glob("exch.exch.*rcgu.o")):
        with p.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and "4exch9duplicate17" in s.name:
                    found.append(c.read_symbol(elf, tab, s))
                if s["st_info"]["type"] == "STT_FUNC" and s.name == "clone_words":
                    vectors.append(c.read_symbol(elf, tab, s))
    func, = found
    words, = vectors
    return func, words


def links(im):
    def raw(a, n):
        p = im.offset(a)
        return im.blob[p:p+n]

    base, text = im.text_bytes()
    hits, vec_hits = [], []
    for op in (b"\xe8", b"\xe9"):
        pos = text.find(op)
        while 0 <= pos <= len(text)-5:
            if base+pos+5+struct.unpack_from("<i", text, pos+1)[0] == CLONE:
                hits.append((base+pos, op.hex()))
            if base+pos+5+struct.unpack_from("<i", text, pos+1)[0] == WORDS:
                vec_hits.append((base+pos, op.hex()))
            pos = text.find(op, pos+1)
    require(hits == [(0x2bf126d, "e8")], "caller")
    require(im.exact_fde(0x2bf00f0) == (0x2bf00f0, 0x2bf1e87), "vote FDE")
    dispatch = raw(0x2bf04da, 37)
    require(dispatch.hex() == "488b8424f80000004883e814b94d000000480f43c8488d0562a0a1fd48630c884801c1ffe1",
            "vote switch")
    table = 0x2bf04f6+struct.unpack_from("<i", dispatch, 24)[0]
    entry = table + 4*(26-20)
    require(table == 0x60a558 and table+struct.unpack("<i", raw(entry, 4))[0] == 0x2bf125d, "tag 26")
    branch = raw(0x2bf125d, 0x2bf12a6-0x2bf125d)
    require(branch[:17].hex() == "488db42400010000488dbc24f0010000e8" and
            branch[21:-4].hex() == ("0f108424f00100000f108c24000200000f10942410020000"
                                    "0f115424280f114c24180f1144240848c704241a000000e9") and
            0x2bf12a6+struct.unpack_from("<i", branch, len(branch)-4)[0] == 0x2bf0515, "vote copy")
    require(im.exact_fde(0x2936420) == (0x2936420, 0x2937647), "second caller FDE")
    require(vec_hits == [(0x2936c3a, "e8"), (0x2bf1083, "e8")], "word callers")
    word_entry = table + 4*(42-20)
    require(table+struct.unpack("<i", raw(word_entry, 4))[0] == 0x2bf1073, "tag 42")
    word_branch = raw(0x2bf1073, 60)
    require(word_branch[:17] == branch[:17] and
            word_branch[21:-4].hex() == ("488b84240002000048894424180f108424f00100000f11442408"
                                         "48c704242a000000e9") and
            0x2bf10af+struct.unpack_from("<i", word_branch, 56)[0] == 0x2bf0515, "word copy")
    call = raw(0x2bf0515, 24)
    require(call[:20].hex() == "488dbc24300400004889e6488b942430030000e8" and
            0x2bf052d+struct.unpack_from("<i", call, 20)[0] == 0x28cd7a0, "apply call")
    require(im.exact_fde(0x28cd7a0) == (0x28cd7a0, 0x28d8ac4), "apply FDE")
    switch = raw(0x28cd7b1, 46)
    require(switch.hex() == ("4989d44989f74c8b364c89f04883e814b94d000000480f43c848897c2408"
                             "488d054ee8d2fd48630c884801c1ffe1"), "apply switch")
    apply_table = 0x28cd7d6+struct.unpack_from("<i", switch, 33)[0]
    require(apply_table == 0x5fc024, "apply table")
    entries = {tag: apply_table+struct.unpack("<i", raw(apply_table+4*(tag-20), 4))[0]
               for tag in (26, 42)}
    require(entries == {26: 0x28cf6b6, 42: 0x28cfc88}, "apply cases")
    tier_case, word_case = raw(entries[26], 36), raw(entries[42], 52)
    require(tier_case.hex() == "4983c708488d7c24204c89fe31d2ff154e74c1030fb74424203da20100000f858d1c0000"
            and word_case.hex() == ("4983c708488d7c24204c89fee8c748bdff0fb74424203da20100000f85a6180000"
                                    "488b442428488b4c2430488b542438488d14d1"), "payload consumers")
    slot = 0x28cf6ca+struct.unpack_from("<i", tier_case, 16)[0]
    guard = 0x28cfc99+struct.unpack_from("<i", word_case, 13)[0]
    rel = im.relative()
    require(slot == 0x64e6b18 and rel[slot] == 0x469be20 and guard == 0x24a4560 and
            im.exact_fde(guard) == (guard, guard+75) and
            im.exact_fde(rel[slot]) == (0x469be20, 0x469c4f4), "apply helpers")
    limit = raw(guard, 18)
    require(limit.hex() == "4889f848817e1010270000762966c7005801", "unsigned length guard")
    apply = dict(call=call.hex(), switch=switch.hex(), entries=entries, tier=tier_case.hex(),
                 words=word_case.hex(), slot=slot, validator=rel[slot], guard=guard, limit=limit.hex())
    print("apply tag 26", hex(rel[slot]), "tag 42", hex(guard), "limit", struct.unpack_from("<I", limit, 7)[0])
    slots = {v: rel[v] for v in (0x64df480, 0x64df498, 0x64df4a0, 0x64efa28)}
    require(all(c.RELATIVE[k] == v for k, v in slots.items()), "slot mismatch")
    require(raw(0x63f0a50, 6).hex() == "ff2522d70f00", "unwind PLT")
    elf = c.ELFFile(BytesIO(im.blob))
    imports = {}
    for section in (".rela.dyn", ".rela.plt"):
        sec = elf.get_section_by_name(section)
        names = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            if r["r_offset"] in (0x64df508, 0x64ee178):
                imports[r["r_offset"]] = (r["r_info_type"], r["r_addend"],
                                          names.get_symbol(r["r_info_sym"]).name)
    require(imports == {0x64df508: (6, 0, "memcpy"), 0x64ee178: (7, 0, "_Unwind_Resume")}, "imports")
    return dict(apply=apply, hits=hits, dispatch=dispatch.hex(), entry=entry, offset=raw(entry, 4).hex(),
                branch=branch.hex(), word_branch=word_branch.hex(), word_hits=vec_hits,
                word_offset=raw(word_entry, 4).hex(), relative=slots, imports=imports)


PROJECT, KEYS, USERS, RELEASE = 0x2699750, 0x244be40, 0x2447f90, 0x26a7b40
PROJECT_FIELDS = [
    (0x18, 4, "4exch6select", 0x28b02b0), (0x49, *c.COPY), (0xb9, *c.FREE),
    (0xe7, 4, "dying_next", KEYS), (0x16d, *c.FREE), (0x197, 4, "dying_next", USERS),
    (0x1b5, *c.COPY), (0x1d5, 4, "drop_in_place", RELEASE), (0x1dd, *c.RESUME),
    (0x1e3, 9, "panic_in_cleanup", 0x64df4c0),
]
for address, first in [(KEYS, 0xe9), (USERS, 0xe5)]:
    c.FIELDS[address] = [(i, *c.FREE) for i in (first, first+69, 0x1f3, 0x388)] + [
        (0x38f, 2, ".data.rel.ro.", 0x642fba8), (0x395, 9, "unwrap_failed", 0x64df830),
        (0x39e, 2, ".data.rel.ro.", 0x642fc20), (0x3a4, 9, "unwrap_failed", 0x64df830)]
c.FIELDS[RELEASE] = [(0x62, *c.FREE), (0x97, 4, "dying_next", USERS)]


def projection(out, probe, im):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "1", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe/"Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    defs = {}
    locations = []
    rel = im.relative()
    for path in sorted((out/"release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as f:
            e = c.ELFFile(f)
            tab = e.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or s["st_size"] not in (487, 938, 171):
                    continue
                func = c.read_symbol(e, tab, s)
                defs[s.name] = func
                if s["st_size"] == 938:
                    for op, va in zip(func[2][4::2], (0x642fba8, 0x642fc20), strict=True):
                        sec = e.get_section_by_name(op[3])
                        r, = e.get_section_by_name(".rela"+op[3]).iter_relocations()
                        require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0), "file pointer")
                        ref = tab.get_symbol(r["r_info_sym"])
                        n, line, col = struct.unpack("<8xQII", sec.data())
                        data = e.get_section(ref["st_shndx"]).data()[ref["st_value"]:][:n]
                        q, p = im.offset(rel[va]), im.offset(va)
                        require(im.blob[q:q+n] == data and data.endswith(b"/navigate.rs") and
                                im.blob[p+8:p+24] == sec.data()[8:], "cursor Location")
                        locations.append((va, rel[va], data.decode(), line, col))
    root = defs["project"]
    helpers = {a: defs[root[2][i][3].removeprefix(".text.")]
               for i, a in [(3, KEYS), (5, USERS), (7, RELEASE)]}
    require(helpers[RELEASE][2][1][3].removeprefix(".text.") == helpers[USERS][0], "release cursor")
    return root, helpers, sorted(locations)


def check_project(im, rows, build):
    (name, data, ops, cie, fde, lsda), helpers, locations = build
    a = PROJECT
    row = rows[a]
    p = im.offset(a)
    target = im.blob[p:p+row["end"]-a]
    require(len(data) == len(target) == 487 and len(ops) == 10, "project extent")
    for caller, site in [(0x2420c90, 0x2420d97), (0x2bf00f0, 0x2bf0323)]:
        q = im.offset(site)
        require(caller <= site < rows[caller]["end"]-4 and im.blob[q] == 0xe8 and
                site+5+struct.unpack_from("<i", im.blob, q+1)[0] == a, "selection call")
    rel = im.relative()
    require(rel[0x64df830] == 0x1680c10 and rel[0x64df4c0] == 0x1680cab, "panic slots")

    def valid(blob, operands):
        placed = bytearray(data)
        for (i, k, d, s), (j, kind, role, dest) in zip(operands, PROJECT_FIELDS, strict=True):
            if (i, k, d) != (j, kind, -4) or role not in s or data[i:i+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, i, dest+d-a-i)
        return placed == blob

    require(valid(target, ops) and not valid(target[:-1], ops) and not valid(target+b"x", ops), "placement")
    for i in range(len(data)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "corrupt selection")
    for i, (o, k, d, s) in enumerate(ops):
        for bad in [(o, k, d, "wrong"), (o, k, d+1, s)]:
            require(not valid(target, ops[:i]+[bad]+ops[i+1:]), "bad selection symbol or addend")
    masks = [dict(offset=i, width=4, kind=k, addend=d) for i, k, d, _ in ops]
    stats = c.compare(data, target, masks)
    mask = {o+j for o, *_ in ops for j in range(4)}
    copies = []
    for v, r in rows.items():
        if r["end"]-v == len(data):
            q = im.offset(v)
            if all(i in mask or x == im.blob[q+i] for i, x in enumerate(data)):
                copies.append(v)
    require(sorted(copies) == [a, 0x57c8f60], "alternative selection")
    alt = 0x57c8f60
    alt_targets = [alt+o+4+struct.unpack_from("<i", im.blob, im.offset(alt)+o)[0] for o, *_ in ops]
    require([i for i, dest in enumerate(alt_targets) if dest != PROJECT_FIELDS[i][3]] == [0,3,5,7], "alternate bindings")
    actual = c.frame(im.blob, im.offset(row["fde"]))
    linked, personality = bytearray(fde), bytearray(cie)
    struct.pack_into("<Ii", linked, 4, row["fde"]+4-row["cie"], a-row["fde"]-8)
    struct.pack_into("<i", linked, 17, row["lsda"]-row["fde"]-17)
    struct.pack_into("<i", personality, 19, 0x64efa28-row["cie"]-19)
    q = im.offset(row["lsda"])
    require(c.frame(im.blob, im.offset(row["cie"])) == personality and
            len(lsda) == 40 and im.blob[q:q+len(lsda)] == lsda, "selection CIE and LSDA")
    require(len(actual) == 60 and len(linked) == 64 and linked[4:] == actual[4:]+bytes(4), "FDE residual")
    print("selection", hex(a), "raw", stats["raw_equal_bytes"], "outside",
          stats["equal_non_relocation_bytes"], "placed", len(data), "CIE LSDA exact, FDE 64 vs 60")
    checked = [c.check(im, rows, v, f) for v, f in helpers.items()]
    return dict(start=a, end=row["end"], symbol=name, source_body_sha256=c.digest(data),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=stats,
                operands=ops, relocations=masks, fields=PROJECT_FIELDS, locations=locations, alternate=(alt, alt_targets),
                frame=row, cie=cie.hex(), fde=fde.hex(), placed_fde=linked.hex(), target_fde=actual.hex(),
                lsda=lsda.hex(), helpers=checked, helper_bytes=[f[1].hex() for f in helpers.values()])


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, vec, project = records
    require((row["start"], row["end"]) == (CLONE, CLONE+268), "clone range")
    window = dict(id=WINDOW_PREFIX+"2ce4120", target="node115", component="exchange",
                  label="Global vote tag 26 margin table clone (0x2ce4120)",
                  start=CLONE, end=CLONE+268, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust 1.95.0 global vote table probe",
                  source=dict(path=body, offset=0, length=268, encoding="binary", body_sha256=row["source_body_sha256"]),
                  boundary_basis="Exact #115 FDE, tag 26 call, complete STT_FUNC and placed unwind",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    require((vec["start"], vec["end"]) == (WORDS, WORDS+256), "word range")
    words = dict(id=WINDOW_PREFIX+"2323710", target="node115", component="exchange",
                 dependency="rust-alloc", label="Global vote tag 42 Vec clone (0x2323710)",
                 start=WORDS, end=WORDS+256, target_body_sha256=vec["target_body_sha256"],
                 source_kind="Rust 1.95.0 alloc slice to_vec",
                 source=dict(path=body, offset=268, length=256, encoding="binary",
                             body_sha256=vec["source_body_sha256"]),
                 boundary_basis="Exact #115 FDE, tag 42 call, complete STT_FUNC and placed unwind",
                 evidence=evidence, relocations=dict(path=evidence, pointer=["records", 1, "relocations"]))
    require(project["start"] == PROJECT and project["end"] == PROJECT+487, "project range")
    selected = dict(id=WINDOW_PREFIX+"2699750", target="node115", component="exchange",
                    label="Extract selected global vote and drop both sets (0x2699750)",
                    start=PROJECT, end=PROJECT+487, target_body_sha256=project["target_body_sha256"],
                    source_kind="Rust 1.95.0 vote selection probe",
                    source=dict(path=body, offset=524, length=487, encoding="binary",
                                body_sha256=project["source_body_sha256"]),
                    boundary_basis="Exact #115 FDE, two callers, complete STT_FUNC, FDE padding gap",
                    evidence=evidence, relocations=dict(path=evidence, pointer=["records", 2, "relocations"]))
    return dict(windows=[window, words, selected], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    refs = links(im)
    print("tag 26 entry", hex(refs["entry"]), "direct call 0x2bf126d")
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        func, vec = compile_clone(d/"first", HERE/"probe")
        require((func, vec) == compile_clone(d/"second", HERE/"probe"), "clean rebuild")
        print("two builds agree")
        record = c.check(im, rows, CLONE, func)
        mask = {i for o, *_ in func[2] for i in range(o, o+4)}
        candidates = []
        for a, row in rows.items():
            if row["end"]-a == len(func[1]):
                p = im.offset(a)
                if all(i in mask or im.blob[p+i] == v for i, v in enumerate(func[1])):
                    candidates.append(a)
        require(sorted(candidates) == [TWIN, CLONE], "equal-size alternatives")
        print("uncounted twin")
        twin = c.check(im, rows, TWIN, func)
        words = c.check(im, rows, WORDS, vec)
        record["source_offset"], words["source_offset"] = 0, len(func[1])
        vector_matches = []
        mask = {i for o, *_ in vec[2] for i in range(o, o+4)}
        for a, row in rows.items():
            if row["end"]-a == len(vec[1]):
                p = im.offset(a)
                if all(i in mask or im.blob[p+i] == v for i, v in enumerate(vec[1])):
                    vector_matches.append(a)
        require(vector_matches == [WORDS], "word copies")
        alt = d/"control/probe"
        shutil.copytree(HERE/"probe", alt)
        dep = "RE-010-i3919-exchange-l1map-try-collect-outlined"
        (d/dep).symlink_to(HERE.parent/dep, target_is_directory=True)
        src = alt/"base/src/lib.rs"
        src.write_text(src.read_text().replace("pub u8", "pub u16"))
        wide, other = compile_clone(d/"wide", alt)
        shutil.copyfile(HERE/"probe/base/src/lib.rs", src)
        shutil.copyfile(HERE/"project.rs", alt/"exch/src/lib.rs")
        build = projection(d/"projection", alt, im)
        require(build == projection(d/"repeat", alt, im), "selection rebuild")
        project = check_project(im, rows, build)
        project["source_offset"] = len(func[1])+len(vec[1])
    require(other[1:] == vec[1:], "independent word clone")
    diffs = [(i, x, y) for i, (x, y) in enumerate(zip(func[1], wide[1])) if x != y]
    print("u16 tier", len(wide[1]), "differences", len(diffs), diffs[:10])
    require(len(wide[1]) == len(func[1]) and [r[:3] for r in wide[2]] == [r[:3] for r in func[2]]
            and diffs == [(122, 182, 183), (133, 64, 102), (134, 136, 137)], "tier width")
    doc = dict(target_sha256=c.TARGET, records=[record, words, project], links=refs, twin=twin,
               wide=dict(body=wide[1].hex(), operands=wide[2], differences=diffs))
    for path, data in [(HERE/"bodies.bin", func[1]+vec[1]+build[0][1]), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
