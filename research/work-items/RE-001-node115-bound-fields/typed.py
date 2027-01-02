"""Link the last descriptor to the optional annotation drop in a single probe."""
import json
from pathlib import Path
import subprocess
import sys
from rebuild import BASE, HERE, TAGS, Target, a, batch, compare, refs, sha, source, uw


def build(lib, out):
    out.mkdir(exist_ok=True)
    group = a.GROUPS.read_text()
    group = group[group.index("#[cfg(not(small_payload))]"):group.index("#[inline(never)]")]
    (out/"groups.rs").write_text(group+(BASE/"group.rs").read_text())
    (out/"token.rs").write_bytes(Path("research/work-items/RE-004-token-annotation-115/annotation.rs").read_bytes())
    key = "0x3d1d470"
    model = source(False, batch(key))
    begin = model.index("#[repr(C)]\npub struct Root3d1d470")
    end = model.find("#[repr(C)]", begin+1)
    row = model[begin:end if end >= 0 else None]
    tag = TAGS["0x64785d0"]
    template = f"Owned<[u64; 14], {tag}>"
    if not (row.count(template) == 1):
        raise AssertionError()
    updated = row.replace(template, "Option<Annotation>")
    wrapper = (HERE/"optional.rs").read_text()
    (out/"optional.rs").write_text(wrapper+"\n"+model[:model.index("#[repr(C)]\npub struct Root")]+updated)
    deps = []
    for name in ("node115_base", "tikv_jemallocator"):
        path, = lib.glob(f"lib{name}-*.rlib")
        deps += ["--extern", f"{name}={path}"]
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=cdylib", "-O",
                    "-Coverflow-checks=yes", "--emit=link", "-Ccodegen-units=1", "-Csave-temps",
                    "-Clto=thin", "-Cllvm-args=-inline-threshold=50", "-L", f"dependency={lib}",
                    *deps, str(out/"optional.rs"), "--out-dir", str(out)], check=True)


def check(t, out):
    path, = out.glob("optional.optional.*.rcgu.o")
    obj = uw.Object(path.read_bytes())
    archive = json.loads((HERE/"census.json").read_text())
    record, = [r for r in archive["records"] if r["start"] == 0x3d1d470]
    defs = {name: (section, pos, size) for names, section, pos, size in obj.functions() for name in names}
    sec, pos, size = defs["visit_0x3d1d470"]
    code = obj.body(sec, pos, size)[0]
    if not (sha(code) == record["source_body_sha256"]):
        raise AssertionError()
    fields = obj.relocations(sec)
    if not (len(fields) == len(record["relocations"])):
        raise AssertionError()
    for r in record["relocations"]:
        kind, sym, add = fields[pos+r["offset"]]
        if not ((kind, add) == (r["kind"], r["addend"])):
            raise AssertionError()
    if not (refs(t, record["start"], t.body(record["start"]))[346][1] == 0x64785d0):
        raise AssertionError()
    table = fields[pos+346][1]
    _, _, table_sec, start, _ = obj.syms[table]
    if not (obj.section(table_sec)[start:start+40] == t.read(0x64785d0, 40)):
        raise AssertionError()
    kind, sym, add = obj.relocations(table_sec)[start]
    if not ((kind, add) == (1, 0) and t.relative[0x64785d0] == 0x3d115f0):
        raise AssertionError()
    drop = obj.symbol(sym)
    if not ("Field$LT$core..option..Option$LT$optional..token..Annotation" in drop):
        raise AssertionError()
    sc, off, n = defs[drop]
    code = obj.body(sc, off, n)[0]
    if not (code.hex() == "31c0483b070f8100000000c3"):
        raise AssertionError()
    kind, sym, add = obj.relocations(sc)[off+7]
    if not ((kind, add) == (4, -4)):
        raise AssertionError()
    inner = obj.symbol(sym)
    if not (inner.endswith("E") and "drop_in_place$LT$optional..token..Annotation" in inner):
        raise AssertionError()
    sc, off, n = defs[inner]
    actual = obj.body(sc, off, n)[0]
    rows = [dict(offset=k-off, kind=kind, width=4, addend=add)
            for k, (kind, sym, add) in sorted(obj.relocations(sc).items()) if off <= k < off+n]
    cmp = compare(actual, t.body(0x3d0bff0), rows)
    if not (n == 189 and not cmp["relocation_qualified"]):
        raise AssertionError()
    print("visitor", size, record["source_body_sha256"], "table", hex(0x64785d0), "drop", code.hex())
    print("inner negative", actual.hex(), rows, cmp["non_relocation_difference_offsets"])


if __name__ == "__main__":
    t = Target()
    if not (__debug__ and sha(t.data) == a.SHA):
        raise AssertionError()
    print("node #115", a.SHA)
    deps, out = map(Path, sys.argv[1:])
    build(deps/"reader/release/deps", out)
    check(t, out)
