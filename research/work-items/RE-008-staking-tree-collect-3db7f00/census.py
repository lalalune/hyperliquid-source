"""Follow both staking ring conversions through post-ThinLTO object relocations."""
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
TREE = ITEMS / "RE-008-node115-lifecycle-btreemap-from-vecdeque"
common = runpy.run_path(str(ITEMS / "RE-008-staking-row208-3bcbc80/census.py"))
Node, NODE, check, sha, fields, follow, cfi, place, frames_of = (
    common[k] for k in ("Node", "NODE", "check", "sha", "fields", "follow", "cfi", "place",
                        "eh_frame_records"))
WINDOW_PREFIX = "node115-staking-tree-ring-collect-"
ROOTS = [("links", 0x3892d40, 0x3db11a0, 0x3572370, 0x43723b0, 0x64e90e0),
         ("convert", 0x387d5c0, 0x3db7f00, 0x35525a0, 0x436d110, 0x64e9140)]
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
       0x64df490: 0x141e251, 0x64e90e0: 0x36e94a0, 0x64e9140: 0x36eb580}
FREE, ALLOC, RESUME = 0x64df4a0, 0x64df480, 0x63f0a50
COLLECT = [0x64df498, ALLOC, FREE, FREE, RESUME]
SYMBOLS = {0x64df498: "raw_vec12handle_error", ALLOC: "_rjem_malloc", FREE: "_rjem_sdallocx",
           0x64df490: "handle_alloc_error", RESUME: "_Unwind_Resume", 0x64dfb50: "memcmp"}
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
UP = RUST + ["--crate-type=rlib", "bridge.rs"]
DOWN = RUST + ["--crate-type=cdylib", "-Csave-temps", "-Cllvm-args=-threads=2",
               "--crate-name=down", "-L", ".", "--extern", "bridge=libbridge.rlib",
               "candidate.rs", "-Clinker=true", "-o", "lib.so", "-Clto=thin"]


def build_delta(records, bodies_sha, census_sha):
    doc, body = [str(ITEMS / HERE.name / f) for f in ("census.json", "bodies.bin")]
    windows = []
    for r, (name, parent, start, *_), size in zip(records, ROOTS, (706, 718), strict=True):
        check(r["start"] == start and r["end"] == start+size and len(r["relocations"]) == 5
              and r["placed_sha256"] == r["target_sha256"], "registration")
        windows.append(dict(id=WINDOW_PREFIX+f"{start:x}", component="staking", dependency="rust-alloc",
                            label=f"Vec from owning {name} ring, tree caller {parent:#x} ({start:#x})",
                            target="node115", start=start, end=start+size, evidence=doc,
                            target_body_sha256=r["target_sha256"], source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE, post-ThinLTO STT_FUNC, CFI and LSDA",
                            source=dict(path=body, offset=r["source_offset"], length=size,
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=doc, pointer=["records", len(windows), "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, doc: census_sha})


def build(up, down, units, bounds=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"bridge.rs").write_text(up)
        (path/"candidate.rs").write_text(down)
        subprocess.run(UP, cwd=path, check=True)
        if bounds:
            text = down[down.index("use bridge::"):] + (HERE/"bounds.rs").read_text()
            (path/"test.rs").write_text(text)
            subprocess.run(RUST + ["--extern", "bridge=libbridge.rlib", "test.rs"], cwd=path, check=True)
            return subprocess.check_output(["./test"], cwd=path, text=True).strip()
        subprocess.run(DOWN + [f"-Ccodegen-units={units}"], cwd=path, check=True)
        funcs = {}
        for file in sorted(path.glob("lib.down.*.rcgu.o")):
            obj = ELFFile(io.BytesIO(file.read_bytes()))
            tab = obj.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if sym["st_info"].type != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "symbol extent")
                funcs.setdefault(sym.name, []).append((obj, tab, sym, sec))
        return funcs


def chain(funcs, name):
    entry, = funcs[name]
    branch, = fields(entry)
    check("BTreeMap" in branch["symbol"] and "from_iter" in branch["symbol"], "tree")
    tree = follow(funcs, entry, branch)
    first = fields(tree)[0]
    check("SpecFromIter" in first["symbol"], "collector")
    return tree, follow(funcs, tree, first)


def sources(shared=True):
    extra = (HERE/"links.rs").read_text()
    up = (TREE/"bridge.rs").read_text()
    if shared:
        up += extra.replace("#[unsafe(no_mangle)]", "#[inline(never)]")
    down = (TREE/"candidate.rs").read_text() + extra
    up += "\npub enum Link { A(K), B(K), C }\n"
    down += "\nuse bridge::Link;\n"
    down += (HERE/"sort.rs").read_text()
    return up, down


LOCATIONS = {0x6465038, 0x64651a0, 0x64650b0, 0x64650c8}
MESSAGES = {0x797cfc, 0x797ed4, 0x4585c0}
COPY, MOVE, PANIC, FAIL, UNWRAP = 0x64df508, 0x64df568, 0x64df730, 0x64df490, 0x64df830
BULK = [ALLOC, ALLOC, ALLOC, FREE, MOVE, MOVE, COPY, COPY, MOVE, COPY,
        0x797cfc, 0x6465038, PANIC, FAIL, 0x797ed4, 0x64651a0, PANIC, FAIL,
        0x4585c0, 0x64650b0, PANIC, FAIL, 0x64650c8, UNWRAP, FREE, FREE, RESUME]
GOT.update({PANIC: 0x1680e60, UNWRAP: 0x1680c10})
SYMBOLS.update({MOVE: "memmove", COPY: "memcpy", PANIC: "panicking5panic", UNWRAP: "unwrap_failed"})


def constants(node, fn):
    obj, tab, _, sec = fn
    data = {}
    for r, dest in zip(obj.get_section_by_name(".rela"+sec.name).iter_relocations(), BULK, strict=True):
        if dest not in LOCATIONS | MESSAGES:
            continue
        sym = tab.get_symbol(r["r_info_sym"])
        section = obj.get_section(sym["st_shndx"])
        start, size = sym["st_value"], sym["st_size"] or section.data_size
        raw = section.data()[start:start+size]
        check(raw == node.read(dest, size) and size > 0, "constant")
        data[hex(dest)] = dict(raw=raw.hex())
        rel = obj.get_section_by_name(".rela"+section.name)
        if dest in MESSAGES:
            check(rel is None and raw.startswith(b"assertion failed"), "assertion")
            continue
        pointer, = rel.iter_relocations()
        source = tab.get_symbol(pointer["r_info_sym"])
        path = obj.get_section(source["st_shndx"]).data()
        check(size == 24 and pointer["r_offset"] == start and pointer["r_info_type"] == 1 and
              source["st_value"] == pointer["r_addend"] == 0 and node.relative(dest) == 0x4344f8 and
              path == node.read(0x4344f8, len(path)) and path.endswith(b"btree/node.rs\0") and
              len(path) == 1+struct.unpack_from("<Q", raw, 8)[0], "source location")
        data[hex(dest)].update(path=path[:-1].decode(), file_va="0x4344f8")
    return data


def compare(node, frames, va, fn, plan, names):
    raw = fn[3].data()
    frame = frames[va]
    size = frame["end"] - va
    target = node.read(va, size)
    rows = fields(fn)
    for row, dest, name in zip(rows, plan, names, strict=True):
        off = row["offset"]
        opcode = b"\xe8"
        if dest in GOT or dest in (MOVE, COPY):
            opcode = b"\xff\x15"
        if dest == 0x64dfb50:
            opcode = b"\x48\x8b\x2d"
        kind = 4 if len(opcode) == 1 else 9
        if dest in LOCATIONS | MESSAGES:
            kind = 2
            opcode = bytes.fromhex("488d15" if dest in LOCATIONS and dest != 0x64650c8 else "488d3d")
        check(row["kind"] == kind
              and raw[off-len(opcode):off] == opcode and name in row["symbol"], "call binding")
        row["destination"] = hex(dest)
    placed = place(raw, va, size, rows, plan)
    check(placed == target, hex(va))
    for i in range(len(plan)):
        wrong = plan.copy()
        wrong[i] += 1
        check(place(raw, va, size, rows, wrong) != target, "destination")
    mask = {j for r in rows for j in range(r["offset"], r["offset"]+4)}
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            linked = place(bad, va, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "field" and i in mask, "operand rejection")
        else:
            check(linked != target, "changed instruction")
    for wrong_size in (raw[:-1], raw+b"\x00"):
        try:
            place(wrong_size, va, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "extent", "length rejection")
        else:
            raise ValueError("wrong extent accepted")
    peers = {}
    for pos, fr in frames.items():
        if fr["end"]-pos != size:
            continue
        data = node.read(pos, size)
        if all(i in mask or x == y for i, (x, y) in enumerate(zip(data, raw, strict=True))):
            peers[hex(pos)] = [hex(pos+r["offset"]+4+struct.unpack_from("<i", data, r["offset"])[0])
                               for r in rows]
    check(peers[hex(va)] == list(map(hex, plan)), "decoded destinations")
    return dict(**frame, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
                relocations=rows, unwind=cfi(node, frame, fn), masked_hits=peers)


def run(node, frames, funcs):
    collectors, callers, gaps = [], [], {}
    offset = 0
    for name, parent, col, bulk, short, slot in ROOTS:
        tree, collector = chain(funcs, name)
        plan = [col, ALLOC, bulk, FREE, short, 0x64df490, slot, FREE, RESUME]
        symbols = ["SpecFromIter", "_rjem_malloc", "bulk_push", "_rjem_sdallocx",
                   "insertion_sort_shift_left", "handle_alloc_error", "driftsort_main",
                   "_rjem_sdallocx", "_Unwind_Resume"]
        callers.append(compare(node, frames, parent, tree, plan, symbols))
        rows = fields(tree)
        small = follow(funcs, tree, rows[4])
        callers.append(compare(node, frames, short, small, [0x64dfb50], ["memcmp"]))
        big = follow(funcs, tree, rows[2])
        if bulk == 0x3572370:
            names = [SYMBOLS.get(dst, ".Lanon.") for dst in BULK]
            result = compare(node, frames, bulk, big, BULK, names)
            result["constants"] = constants(node, big)
            callers.append(result)
        else:
            gaps[hex(bulk)] = common["gaps"](node, frames, bulk, big)
        check(rows[6]["symbol"] not in funcs, "external driftsort")
        row = compare(node, frames, col, collector, COLLECT, [SYMBOLS[d] for d in COLLECT])
        row["source_offset"] = offset
        offset += row["end"] - col
        collectors.append(row)
    return collectors, callers, gaps


def anchors(node, frames):
    for slot, dest in GOT.items():
        check(node.relative(slot) == dest, "relative binding")
    elf = ELFFile(io.BytesIO(node.data))
    for table, slot, kind, symbol in [(".rela.plt", 0x64ee178, 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64dfb50, 6, "memcmp"),
                                      (".rela.dyn", COPY, 6, "memcpy"), (".rela.dyn", MOVE, 6, "memmove")]:
        row, = [r for r in elf.get_section_by_name(table).iter_relocations() if r["r_offset"] == slot]
        check(row["r_info_type"] == kind and
              elf.get_section_by_name(".dynsym").get_symbol(row["r_info_sym"]).name == symbol, symbol)
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "resume PLT")
    xrefs = []
    for start, site, dst in [(0x3ce1080, 0x3ce126a, 0x3892d40), (0x3892d40, 0x3892d6c, 0x3db11a0),
                             (0x3c3d480, 0x3c3eddf, 0x387d5c0), (0x387d5c0, 0x387d5ec, 0x3db7f00)]:
        data = node.read(site, 5)
        check(start < site <= frames[start]["end"]-5 and
              data == b"\xe8"+struct.pack("<i", dst-site-5), "parent call")
        xrefs.append(dict(frame=frames[start], site=hex(site), dest=hex(dst), raw=data.hex()))
    return xrefs


def main():
    node = Node()
    check(sha(node.data) == NODE, "digest")
    frames = {r["start"]: r for r in frames_of(node.data)[1]}
    xrefs = anchors(node, frames)
    up, down = sources()
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    check(version.startswith("rustc 1.95.0 "), "compiler")
    tests = build(up, down, 8, bounds=True)
    result = run(node, frames, build(up, down, 8))
    check(result == run(node, frames, build(up, down, 8)), "two builds")
    rows, callers, gaps = result
    alternate = up.replace("pub enum Link { A(K), B(K), C }", "pub type Link = [u8; 21];")
    tree, col = chain(build(alternate, down, 8), "links")
    check(col[3].data().hex() == rows[0]["raw"], "array collector")
    diffs = [i for i, (x, y) in enumerate(zip(tree[3].data(), bytes.fromhex(callers[0]["raw"]),
                                             strict=True)) if x != y]
    array_tree = tree[3].data().hex()
    check(diffs == [186, 187], "array caller")
    control = build(up, down, 16)
    short = {}
    for name, parent, start, *_ in ROOTS:
        tree, col = chain(control, name)
        check(tree[3].data().hex() == next(c["raw"] for c in callers if c["start"] == parent),
              "control caller")
        short[hex(start)] = common["gaps"](node, frames, start, col)
    check([len(r["raw"])//2 for r in short.values()] == [463, 466], "16 CGUs")
    bodies = b"".join(bytes.fromhex(r["raw"]) for r in rows)
    doc = dict(target_sha256=NODE, compiler=version, bridge=UP, downstream=DOWN, units=8,
               source_sha256=[sha(s.encode()) for s in (up, down)], records=rows, context=callers,
               xrefs=xrefs, slots={hex(k): hex(v) for k, v in GOT.items()}, bulk_push_gaps=gaps,
               control_16_units=short, tests=tests, array_tree=array_tree,
               array_differences=diffs)
    for path, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/path).write_bytes(data)
        check((HERE/path).read_bytes() == data, path)
    print("Linux x86-64 #115", NODE, version)
    print(tests)
    print("Two builds agree. Byte, extent and destination controls passed.")
    for r in rows+callers:
        exact = [k for k, v in r["masked_hits"].items() if v == r["masked_hits"][hex(r["start"])]]
        print(hex(r["start"]), "raw", r["raw_equal"], "placed", r["end"]-r["start"],
              "fields", len(r["relocations"]), "LSDA", len(r["unwind"]["lsda"])//2,
              "extra CFI nops", r["unwind"]["extra_nops"], "masked hits", len(r["masked_hits"]),
              "same destinations", exact)
    print("Array variant differs only at caller offsets", diffs, "collector unchanged")
    for k, r in {**gaps, **short}.items():
        print("unmatched", k, len(r["raw"])//2, "vs", len(r["target"])//2)


if __name__ == "__main__":
    main()
