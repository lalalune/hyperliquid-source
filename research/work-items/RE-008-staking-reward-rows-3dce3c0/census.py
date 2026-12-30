"""RE-008 #3928: follow the reward map into the owning row collector and staging step."""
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
tools = runpy.run_path(str(ITEMS/"RE-008-staking-row208-3bcbc80/census.py"))
Node, NODE, check, sha, fields, follow, cfi, place, frames_of = (
    tools[k] for k in ("Node", "NODE", "check", "sha", "fields", "follow", "cfi", "place",
                       "eh_frame_records"))
WINDOW_PREFIX = "node115-staking-reward-rows-3dce3c0"
MAP, COL, STEP, DEDUP, TREE = 0x3bcb810, 0x3dce3c0, 0x3d66500, 0x3d99e80, 0x3885000
SHORT, RESERVE, PROFILES, ACTIVE = 0x4370660, 0x43bd910, 0x4554cb0, 0x4553fd0
ERR, MALLOC, FREE, RESUME, CMP = 0x64df498, 0x64df480, 0x64df4a0, 0x63f0a50, 0x64dfb50
UNDER, OVER = 0x6487478, 0x6487460
SLOTS = {ERR: 0x141e264, MALLOC: 0x6355830, FREE: 0x635de30, 0x64df490: 0x141e251,
         0x64e93e0: 0x36fce70, 0x64e91b0: 0x36ee150, 0x64e4ea8: 0x4524e40}
PLAN = {
    MAP: [COL, DEDUP, TREE, 0x4568770, SHORT, 0x64e93e0, FREE, RESUME],
    COL: [STEP, ERR, MALLOC, RESERVE, STEP, ERR, FREE, RESUME],
    STEP: [0x37c2ef0, CMP, PROFILES, CMP, ACTIVE, CMP, 0x4590b8, 0x451210, 0x450170,
           0x459090, 0x459090, 0x459360, 0x458d58, 0x3ccdf00, 0x3f16c10,
           UNDER, 0x64e4ea8, OVER, 0x64e4ea8],
    TREE: [0x3d79eb0, MALLOC, 0x354a540, FREE, SHORT, 0x64df490, 0x64e91b0, FREE, RESUME],
    DEDUP: [], PROFILES: [CMP]*5, ACTIVE: [CMP]*5, SHORT: [CMP], RESERVE: [ERR, 0x43bd550, ERR],
}
NAMES = {ERR: "handle_error", MALLOC: "_rjem_malloc", FREE: "_rjem_sdallocx",
         RESUME: "_Unwind_Resume", CMP: "memcmp", COL: "SpecFromIter", STEP: "4next",
         TREE: "BTreeMap", DEDUP: "dedup_by", SHORT: "insertion_sort_shift_left",
         0x4568770: "shrink_to", 0x64e93e0: "driftsort_main", 0x64e91b0: "driftsort_main",
         0x37c2ef0: "4next", PROFILES: "binary_search_by", ACTIVE: "binary_search_by",
         0x3ccdf00: "entry", 0x3f16c10: "or_default", UNDER: "anon.", OVER: "anon.",
         0x64e4ea8: "report", RESERVE: "do_reserve_and_handle", 0x43bd550: "finish_grow",
         0x3d79eb0: "from_iter", 0x354a540: "bulk_push", 0x64df490: "handle_alloc_error"}
PACK, BULK, MOVE, COPY = 0x3d79eb0, 0x354a540, 0x64df568, 0x64df508
SLOTS.update({0x64df730: 0x1680e60, 0x64df830: 0x1680c10})
NAMES.update({MOVE: "memmove", COPY: "memcpy", 0x64df730: "panicking5panic", 0x64df830: "unwrap_failed"})
PLAN[PACK] = [FREE, MOVE, RESERVE, COPY, RESUME, FREE, FREE, RESUME]
PLAN[BULK] = [MALLOC, MALLOC, MALLOC, FREE, MOVE, MOVE, COPY, COPY, MOVE, COPY, 0x64df490,
              0x797cfc, 0x6465038, 0x64df730, 0x797ed4, 0x64651a0, 0x64df730, 0x64df490,
              0x4585c0, 0x64650b0, 0x64df730, 0x64df490, 0x64650c8, 0x64df830, FREE, FREE, RESUME]
RUST = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
UP = RUST + ["--crate-type=rlib", "bridge.rs"]
DOWN = ["rustc", "+1.95.0", "--edition=2024", "--crate-name=p", "-Copt-level=3",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Crelocation-model=pic",
        "-Cllvm-args=-import-instr-limit=100", "probe.rs"] + tools["THIN"] + ["--extern", "bridge=libbridge.rlib"]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == COL and row["end"] == 0x3dce6a1 and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 8, "window")
    body, doc = [str(ITEMS/HERE.name/f) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX, target="node115", component="staking", dependency="rust-alloc",
                  start=COL, end=row["end"], label="Validator reward Vec from mapped stakes (0x3dce3c0)",
                  target_body_sha256=row["target_sha256"], source_kind="sysroot-crate rebuild",
                  evidence=doc, boundary_basis="Complete #115 FDE, rustc STT_FUNC, LSDA and CFI",
                  source=dict(path=body, encoding="binary", offset=0, length=737, body_sha256=bodies_sha),
                  relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, doc: census_sha})


def build(up, down, test=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        (path/"bridge.rs").write_text(up, encoding="utf-8")
        subprocess.run(UP, cwd=path, check=True)
        if test:
            source = down.split("use std::alloc")[0].rstrip().removesuffix("}")
            source += (HERE/"bounds.rs").read_text(encoding="utf-8") + "\n}\nfn main(){staking::bounds()}\n"
            (path/"test.rs").write_text(source, encoding="utf-8")
            subprocess.run(RUST+["--extern", "bridge=libbridge.rlib", "test.rs"], cwd=path, check=True)
            return subprocess.check_output(["./test"], cwd=path, text=True).strip()
        (path/"probe.rs").write_text(down, encoding="utf-8")
        subprocess.run(DOWN, cwd=path, check=True)
        funcs, tables = {}, []
        for f in sorted(path.glob("lib.*.rcgu.o")):
            if ".p." not in f.name and ".bridge." not in f.name:
                continue
            obj = ELFFile(io.BytesIO(f.read_bytes()))
            tab = obj.get_section_by_name(".symtab")
            tables.append((obj, tab))
            for sym in tab.iter_symbols():
                if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                    sec = obj.get_section(sym["st_shndx"])
                    check(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "function")
                    funcs.setdefault(sym.name, []).append((obj, tab, sym, sec))
        return funcs, tables


def constants(node, fn, tables, base):
    obj, tab, _, sec = fn
    result = {}
    rels = obj.get_section_by_name(".rela"+sec.name)
    for r, va in zip(rels.iter_relocations(), PLAN[base], strict=True):
        if r["r_info_type"] != 2:
            continue
        sym = tab.get_symbol(r["r_info_sym"])
        if base == BULK:
            owner, syms = obj, tab
            if sym["st_shndx"] == "SHN_UNDEF":
                owner, syms, sym = next((o, t, s) for o, t in tables for s in t.get_symbol_by_name(sym.name) or []
                                        if s["st_shndx"] != "SHN_UNDEF")
            section = owner.get_section(sym["st_shndx"])
            start = sym["st_value"]
            size = sym["st_size"] or section.data_size
            raw = section.data()[start:start+size]
            check(raw == node.read(va, size) and size, "bulk data")
            result[hex(va)] = raw.hex()
            if va < 0x1000000:
                check(raw.startswith(b"assertion failed"), "panic text")
                continue
            ref = sym
        elif va not in (UNDER, OVER):
            size = 16 if va in (0x451210, 0x450170) else 8
            start = sym["st_value"]
            raw = obj.get_section(sym["st_shndx"]).data()[start:start+size]
            check(raw == node.read(va, size), "numeric data")
            result[hex(va)] = raw.hex()
            continue
        else:
            owner, syms, ref = next((o, t, s) for o, t in tables for s in t.get_symbol_by_name(sym.name) or []
                                if s["st_shndx"] != "SHN_UNDEF")
        loc = owner.get_section(ref["st_shndx"])
        ptr, = owner.get_section_by_name(".rela"+loc.name).iter_relocations()
        raw = loc.data()
        check(ref["st_value"] == ptr["r_offset"] == 0 and ptr["r_info_type"] == 1 and
              len(raw) == 24 and raw == node.read(va, 24), "report location")
        file = syms.get_symbol(ptr["r_info_sym"])
        off = file["st_value"] + ptr["r_addend"]
        length, line, tail = struct.unpack_from("<QII", raw, 8)
        name = owner.get_section(file["st_shndx"]).data()[off:off+length]
        check(name == node.read(node.relative(va), length), "file bytes")
        if base == BULK:
            check(name.endswith(b"btree/node.rs") and node.relative(va) == 0x4344f8, "tree path")
        else:
            check((name, line) == (
            (b"l1/src/qtys/impl_wei.rs", 6) if va == UNDER else (b"l1/src/qtys/mod.rs", 835)), "file")
        result[hex(va)] = dict(raw=raw.hex(), file=name.decode(), line=line, trailing_word=tail,
                               target_pointer=hex(node.relative(va)))
    return result


def compare(node, frames, va, fn):
    raw = fn[3].data()
    frame = frames[va]
    size = frame["end"] - va
    target = node.read(va, size)
    rows = fields(fn)
    plan = PLAN[va]
    for r, dest in zip(rows, plan, strict=True):
        off = r["offset"]
        kind = 9 if dest in SLOTS or dest in (CMP, MOVE, COPY) else (2 if dest not in NAMES or dest in (UNDER, OVER) else 4)
        check(r["kind"] == kind and NAMES.get(dest, "anon." if va == BULK else ".LCPI") in r["symbol"], "binding")
        if kind == 4:
            check(raw[off-1] in (0xe8, 0xe9) and dest in frames or
                  (dest == RESUME and raw[off-1] == 0xe8), "call")
        elif kind == 9:
            check(raw[off-2:off] in (b"\xff\x15", b"\xff\x25") or
                  (dest == CMP and raw[off-3:off] in (b"\x48\x8b\x2d", b"\x4c\x8b\x25")), "GOT")
        else:
            check(va in (STEP, BULK) and (raw[off-1] & 0xc7) == 5, "RIP data")
        r["destination"] = hex(dest)
    placed = place(raw, va, size, rows, plan)
    check(placed == target, hex(va))
    for i in range(len(plan)):
        wrong = plan.copy()
        wrong[i] += 1
        check(place(raw, va, size, rows, wrong) != target, "edge")
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            out = place(bad, va, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in rows), "field")
        else:
            check(out != target, "changed byte")
    for bad in (raw[:-1], raw+b"\0"):
        try:
            place(bad, va, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "extent", "length")
        else:
            raise ValueError("extent control accepted")
    return dict(**frame, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
                relocations=rows, unwind=cfi(node, frame, fn))


def run(node, frames, pair):
    fs, tables = pair
    entry, = fs["run"]
    root = follow(fs, entry, fields(entry)[0])
    check("L1Map" in root[2].name, "map")
    functions = {MAP: root}
    gaps = {}
    for parent in (MAP, COL, STEP, TREE, PACK, RESERVE):
        fn = functions[parent]
        for row, dst in zip(fields(fn), PLAN[parent], strict=True):
            if row["kind"] != 4 or dst == RESUME:
                continue
            callee = follow(fs, fn, row)
            if dst in PLAN:
                if dst == SHORT and dst in functions:
                    alt = compare(node, frames, dst, callee)
                    check(alt["raw"] == functions[dst][3].data().hex(), "shared insertion sort")
                    continue
                if dst in functions:
                    check(functions[dst] is callee, "shared callee")
                functions[dst] = callee
            else:
                gaps[hex(dst)] = tools["gaps"](node, frames, dst, callee)
    matches = {hex(v): compare(node, frames, v, functions[v]) for v in PLAN}
    data = {hex(v): constants(node, functions[v], tables, v) for v in (STEP, BULK)}
    data["second_sort_symbol"] = alt["symbol"]
    return matches, gaps, data


def main():
    node = Node()
    frames = {r["start"]: r for r in frames_of(node.data)[1]}
    for slot, expected in SLOTS.items():
        check(node.relative(slot) == expected, "GOT")
    check(node.read(RESUME, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-RESUME-6), "PLT")
    elf = ELFFile(io.BytesIO(node.data))
    for table, addr, typ, name in [(".rela.dyn", CMP, 6, "memcmp"),
                                   (".rela.dyn", MOVE, 6, "memmove"), (".rela.dyn", COPY, 6, "memcpy"),
                                   (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
        r, = [x for x in elf.get_section_by_name(table).iter_relocations() if x["r_offset"] == addr]
        check(r["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name, "import")
    check(frames[0x422c320]["end"] == 0x422c95f and
          node.read(0x422c7fc, 5) == b"\xe8"+struct.pack("<i", MAP-0x422c801), "outer")
    up, down = [(HERE/k).read_text(encoding="utf-8") for k in ("bridge.rs", "probe.rs")]
    result = run(node, frames, build(up, down))
    check(result == run(node, frames, build(up, down)), "repeatability")
    matches, gaps, data = result
    for key, r in matches.items():
        print(key, "raw", r["raw_equal"], "placed", r["end"]-r["start"],
              "fields", len(r["relocations"]), "LSDA", len(r["unwind"]["lsda"])//2,
              "extra CFI nops", r["unwind"]["extra_nops"])
    for key, r in gaps.items():
        print(key, "unmatched", len(r["raw"])//2, "vs", len(r["target"])//2)
    tests = build(up, down, test=True)
    check(tests == "728 reward cases", "boundary harness")
    row = matches.pop(hex(COL))
    row["source_offset"] = 0
    raw = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    hits = []
    for va, frame in frames.items():
        if frame["end"]-va == len(raw):
            target = node.read(va, len(raw))
            if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, target, strict=True))):
                hits.append(hex(va))
    check(hex(COL) in hits, "collector scan")
    print("Masked collector hits", hits)
    controls = {}
    for key, source, probe in [
        ("lower", up.replace("r.size_hint()", "(0, r.size_hint().1)"), down),
        ("current", up, down.replace("(*u, s.wei)", "(*u, s.other)")),
    ]:
        fs, _ = build(source, probe)
        root = fs["run"][0]
        parent = follow(fs, root, fields(root)[0])
        col = follow(fs, parent, fields(parent)[0])
        step = follow(fs, col, fields(col)[0])
        control = col[3].data()
        next_raw = step[3].data()
        check((control == raw) == (key == "current"), "collector control")
        check((next_raw.hex() == matches[hex(STEP)]["raw"]) == (key == "lower"), "step control")
        controls[key] = dict(collector=control.hex(), step=next_raw.hex())
        print(key, "collector", len(control), "step", len(next_raw))
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    check(compiler.startswith("rustc 1.95.0 "), "compiler")
    doc = dict(target_sha256=NODE, compiler=compiler, bridge=UP, downstream=DOWN,
               sources=[sha(s.encode()) for s in (up, down)], records=[row], context=matches,
               gaps=gaps, data=data, tests=tests, masked_hits=hits, controls=controls,
               slots={hex(k):hex(v) for k,v in SLOTS.items()}, outer=frames[0x422c320])
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(NODE, compiler)
    print(tests, "passed. Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
