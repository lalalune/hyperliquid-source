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


def write_sources(out):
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
    (out / "apply.rs").write_text(src)
    (out / "alloc.rs").write_bytes((HERE.parent / "RE-009-node115-abci-maintenance-thread/probe/alloc.rs").read_bytes())


def compile_objects(verify):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        write_sources(out)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pie", "-Awarnings", "--crate-type=rlib", "-Csave-temps",
                        "-Ccodegen-units=4", "apply.rs"], cwd=out, check=True)
        functions = {}
        for path in sorted(out.glob("apply*.o")):
            blob = path.read_bytes()
            obj = uc.Object(blob)
            elf = ELFFile(io.BytesIO(blob))
            syms = elf.get_section_by_name(".symtab")
            for aliases, section, offset, size in obj.functions():
                for name in aliases:
                    if name not in ("compact", "expanded") and not any(k in name for k in (
                            "9zip_equal17h", "Result$LT$apply..row_type..Row", "vec..into_iter..IntoIter")):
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
                    pad = verify.first_pad(obj.frame(section, offset), size) if name in verify.LAYOUTS else None
                    verify.require(name not in functions, "ambiguous definition")
                    functions[name] = body, sorted(refs), pad
        return functions


def references(target, verify):
    result = {}
    for folder, index, raw in [(JOIN, "records.json", bytes.fromhex((JOIN / "rebuilt.hex").read_text())),
                               (CONVERSIONS, "compiled.json", (CONVERSIONS / "bodies.bin").read_bytes())]:
        for r in json.loads((folder / index).read_bytes())["records"]:
            va = r["start"]
            if va not in HELPERS.values():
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


def rebuild(verify, target):
    functions = compile_objects(verify)
    result = compare(verify, target, functions)
    verify.require(compare(verify, target, compile_objects(verify)) == result, "unstable typed comparison")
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
    return result
