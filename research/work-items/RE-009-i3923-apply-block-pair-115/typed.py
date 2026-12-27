"""Compile an action-type control and follow each selector's own call relocations."""
import io
import json
from pathlib import Path
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
import unwind_compare_115 as uc

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CONVERSIONS = HERE.parent / "RE-009-node115-abci-outcome-map-conversions"
JOIN = HERE.parent / "RE-001-node115-foundation-zip"
HELPERS = {"payload_drop": 0x59CE450, "zip_results": 0x4E44EF0,
           "release_element": 0x5B232A0, "merged_drop": 0x59D35B0}


def write_sources(out, catchup=False):
    """Reuse the prior Slot, Result and zip_equal definitions in scratch."""
    def change(before, after, count=1):
        nonlocal src
        if src.count(before) != count:
            raise ValueError("action source anchor " + before)
        src = src.replace(before, after)

    src = (HERE / "apply.rs").read_text()
    slots = (CONVERSIONS / "probe/types.rs").read_text().split("#[repr(u16)]")
    rows = (CONVERSIONS / "probe/up.rs").read_text().split('#![crate_type = "lib"]')
    _, slots = slots
    _, rows = rows
    (out / "types.rs").write_text("#[repr(u16)]" + slots)
    (out / "rows.rs").write_text(rows)
    change("Vec<Option<Vec<u8>>>", "Vec<Vec<Slot>>")
    change("payload: Vec<u8>", "payload: Vec<Slot>")
    change("let Some(payload) = payload else { break };", "")
    first = src.index("#[repr(C)]\nstruct Element")
    last = src.index("#[repr(C)]\nstruct Value", first)
    change(src[first:last], 'mod row_type { include!("rows.rs"); }\ntype Element = row_type::Item;\n')
    change("-> Vec<[u64; 3]>;", "-> Vec<Vec<Element>>;", 3)
    first = src.index("        for item in unsafe")
    last = src.index("            drop(if CATCH", first)
    change(src[first:last], """        for (idx, rows) in zip_equal(indexed, results) {
            let item = Merged { key: idx.index, value: Value { prefix: idx.prefix, rows } };
""")
    src += '\ninclude!("types.rs");\n'
    src += (ROOT / "src/node115-base/src/zip_equal.rs").read_text()
    change("pub fn zip_equal", "#[inline(never)]\npub fn zip_equal")
    src += """
const _: () = {
    assert!(size_of::<Slot>() == 112 && size_of::<Element>() == 64);
    assert!(size_of::<(Indexed, Vec<Element>)>() == 64);
};
"""
    if catchup:
        # Keep the same specializations as foundation-zip/layouts.rs.
        src += """
#[unsafe(no_mangle)]
pub fn retain() {
    type Right = Vec<Element>;
    use std::hint::black_box;
    black_box(zip_equal::<Indexed, Right> as fn(_, _) -> _);
    black_box(Vec::<(Indexed, Right)>::from_iter::<
        std::iter::Zip<std::vec::IntoIter<Indexed>, std::vec::IntoIter<Right>>
    > as fn(_) -> _);
    black_box(std::mem::drop::<Vec<Right>> as fn(_));
    black_box(std::mem::drop::<Right> as fn(_));
    black_box(std::mem::drop::<Element> as fn(_));
}
"""
    (out / "apply.rs").write_text(src)
    (out / "alloc.rs").write_bytes((HERE.parent / "RE-009-node115-abci-maintenance-thread/probe/alloc.rs").read_bytes())


def compile_objects(verify, catchup=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        write_sources(out, catchup)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pie", "-Awarnings", "--crate-type=rlib", "-Csave-temps",
                        f"-Ccodegen-units={1 if catchup else 4}", "apply.rs"], cwd=out, check=True)
        functions = {}
        for path in sorted(out.glob("apply*.o")):
            blob = path.read_bytes()
            obj = uc.Object(blob)
            elf = ELFFile(io.BytesIO(blob))
            syms = elf.get_section_by_name(".symtab")
            for aliases, section, offset, size in obj.functions():
                for name in aliases:
                    if name not in verify.LAYOUTS and not any(k in name for k in (
                            "3vec16in_place_collect", "9zip_equal17h", "vec..Vec$LT$T$C$A$GT$$u20$as", "Result$LT$apply..row_type..Row", "vec..into_iter..IntoIter")):
                        continue
                    sec = elf.get_section(section)
                    body = sec.data()
                    verify.require(not offset and len(body) == size, "typed function extent")
                    rel = elf.get_section_by_name(".rela" + sec.name)
                    refs = []
                    if rel is not None:
                        verify.require(rel["sh_info"] == section, "typed relocation section")
                        for r in rel.iter_relocations():
                            sym = syms.get_symbol(r["r_info_sym"])
                            dest = sym.name or elf.get_section(sym["st_shndx"]).name
                            refs.append([r["r_offset"], r["r_info_type"], r["r_addend"], dest.removeprefix(".text.")])
                    metadata = verify.first_pad(obj.frame(section, offset), size) if name in verify.LAYOUTS else None
                    if "9zip_equal17h" in name:
                        metadata = obj.frame(section, offset)["sites"]
                    verify.require(name not in functions, "ambiguous definition")
                    functions[name] = body, sorted(refs), metadata
        return functions


def references(target, verify):
    result = {}
    for folder, index, raw in [(JOIN, "records.json", bytes.fromhex((JOIN / "rebuilt.hex").read_text())),
                               (CONVERSIONS, "compiled.json", (CONVERSIONS / "bodies.bin").read_bytes())]:
        doc = json.loads((folder / index).read_bytes())
        needed = set(HELPERS.values()) | {va for chain in FAILURE.values() for va, _ in chain}
        for r in doc["records"] + doc.get("rechecked", []):
            va = r["start"]
            if va not in needed:
                continue
            n, at = r["end"] - va, r["source_offset"]
            body = raw[at:at+n]
            verify.require(target.fdes[va]["end"] == r["end"] and len(body) == n
                           and verify.digest(body) == r["source_body_sha256"]
                           and verify.digest(target.body(va, n)) == r["target_body_sha256"], "typed reference")
            result[va] = body, [[f["offset"], f["kind"], f["addend"]] for f in r["relocations"]]
    return result


def compare(verify, target, funcs):
    prior = references(target, verify)
    roles, helpers, callers = {}, {}, {}
    for role, va in HELPERS.items():
        expected, shape = prior[va]
        symbol, = [s for s, (body, _, _) in funcs.items() if body == expected]
        _, refs, _ = funcs[symbol]
        verify.require([r[:3] for r in refs] == shape, "helper relocation shape")
        node = target.body(va, len(expected))
        offsets = {i for off, _, _ in shape for i in range(off, off+4)}
        verify.require(len(offsets) == 4*len(shape) and max(offsets) < len(expected)
                       and all(a == b or i in offsets for i, (a, b) in enumerate(zip(expected, node, strict=True))),
                       "typed non-relocation bytes")
        roles[symbol] = role
        helpers[role] = dict(symbol=symbol, va=va, size=len(expected), sha256=verify.digest(expected), fields=shape)
    merged = helpers["merged_drop"]
    row = helpers["release_element"]
    _, refs, _ = funcs[merged["symbol"]]
    for offset in (126, 254):
        verify.require([offset, 4, -4, row["symbol"]] in refs, "merged row cleanup")
        pc = merged["va"] + offset - 1
        call = target.body(pc, 5)
        verify.require(call[0] == 0xe8 and pc + 5 + int.from_bytes(call[1:], "little", signed=True) == row["va"],
                       "node row cleanup")
    for name in ("compact", "expanded"):
        va, n, _ = verify.LAYOUTS[name]
        native = verify.project(target.body(va, n), name, verify.first_pad(target.frame(va), n), local=roles)
        body, refs, pad = funcs[name]
        source = verify.project(body, name, pad, refs, local=roles)
        verify.equal_edges(native, source)
        callers[name] = dict(size=len(body), sha256=verify.digest(body), target=native["calls"],
                             compiler=source["calls"], edges=source["edges"])
    return dict(helpers=helpers, callers=callers)


# Each pair is a node address and the offset of its call to the next helper.
# The final outcome destructor is the end of the path.
FAILURE = {
    False: [(0x4E44EF0, 0xB1), (0x4E4DF10, 7), (0x5B4E6C0, 0x43), (0x5B232A0, None)],
    True: [(0x26A1E90, 0xB1), (0x26A8AB0, 0x63), (0x230F410, None)],
}


def failure_path(verify, target, funcs, catchup):
    """Resolve from the caller, never by choosing a helper with similar bytes."""
    chain = FAILURE[catchup]
    prior = references(target, verify)
    entries = {"catchup": 0x55B} if catchup else {"compact": 0x503, "expanded": 0x57F}
    join = None
    offsets = {}
    for layout, call in entries.items():
        body, fields, pad = funcs[layout]
        (off, kind, add, symbol), = [r for r in fields if "9zip_equal17h" in r[3] and r[0] < pad]
        verify.require((kind, add) == (4, -4) and body[off-1:off+4] == b"\xe8" + bytes(4), "join field")
        verify.require(join is None or symbol == join, "shared join")
        join = symbol
        pc = verify.LAYOUTS[layout][0] + call
        edge = target.body(pc, 5)
        verify.require(edge[0] == 0xe8 and pc + 5 + int.from_bytes(edge[1:], "little", signed=True)
                       == chain[0][0], "node join")
        offsets[layout] = dict(target=call, compiler=off-1, compiler_size=len(body))

    sites = funcs[join][2]
    verify.require(sites == target.frame(chain[0][0])["sites"] and (144, 25, 171, 0) in sites,
                   "join call-site table")
    summary = []
    symbol = join
    for index, (va, call) in enumerate(chain):
        body, refs, _ = funcs[symbol]
        expected, shape = prior[va]
        verify.require(body == expected and [r[:3] for r in refs] == shape, "join cleanup definition")
        node = target.body(va, len(body))
        mask = {i for at, _, _ in shape for i in range(at, at + 4)}
        verify.require(len(mask) == 4 * len(shape) and max(mask) < len(body)
                       and all(x == y or i in mask for i, (x, y) in enumerate(zip(body, node, strict=True))),
                       "join cleanup target")
        summary.append(dict(start=va, size=len(body), sha256=verify.digest(body), call=call, fields=shape))
        if call is None:
            break
        (_, kind, add, symbol), = [r for r in refs if r[0] == call + 1]
        verify.require((kind, add) == (4, -4) and body[call:call+5] == b"\xe8" + bytes(4), "cleanup field")
        dest = va + call + 5 + int.from_bytes(node[call+1:call+5], "little", signed=True)
        verify.require(dest == chain[index+1][0], "cleanup target")
    return dict(callers=offsets, sites=sites, helpers=summary)


def rebuild(verify, target):
    functions = compile_objects(verify)
    result = compare(verify, target, functions)
    other = compile_objects(verify)
    verify.require(compare(verify, target, other) == result, "unstable typed comparison")
    # All helpers remain in the object set. Only the references are changed.
    symbols = {role: data["symbol"] for role, data in result["helpers"].items()}
    for key in ("compact", "expanded", symbols["merged_drop"]):
        body, refs, pad = functions[key]
        before = symbols["release_element" if key == symbols["merged_drop"] else "payload_drop"]
        changed = [[off, kind, add, symbols["zip_results"] if sym == before else sym]
                   for off, kind, add, sym in refs]
        verify.require(refs != changed, "missing control edge")
        try:
            compare(verify, target, {**functions, key: (body, changed, pad)})
        except ValueError as exc:
            verify.require(str(exc).startswith(("call roles", "merged row cleanup")), "unexpected control failure")
        else:
            raise ValueError("misbound action cleanup accepted")
    import collector

    paths = {}
    sections = {}
    collectors = {}
    for catchup, label in ((False, "live"), (True, "catchup")):
        build = compile_objects(verify, True) if catchup else functions
        path = failure_path(verify, target, build, catchup)
        repeat = compile_objects(verify, True) if catchup else other
        verify.require(path == failure_path(verify, target, repeat, catchup), "unstable join path")
        # Redirect the panic cleanup to the join itself without disturbing the field or code bytes.
        join, = [name for name in build if "9zip_equal17h" in name]
        body, fields, sites = build[join]
        wrong = [[off, kind, add, join if off == 0xb2 else dest] for off, kind, add, dest in fields]
        try:
            failure_path(verify, target, {**build, join: (body, wrong, sites)}, catchup)
        except ValueError as exc:
            verify.require(str(exc) == "join cleanup definition", "unexpected join failure")
        else:
            raise ValueError("redirected join cleanup accepted")
        measured, body = collector.compare(verify, target, build, catchup)
        verify.require((measured, body) == collector.compare(verify, target, repeat, catchup),
                       "unstable collector")
        sections[label + "_collector.bin"] = body
        collectors[label] = measured
        paths[label] = path
    result["collectors"] = collectors
    result["failure_paths"] = paths
    return result, sections
