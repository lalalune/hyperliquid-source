"""Link the last descriptor to the optional annotation drop in a single probe."""
import json
from pathlib import Path
import subprocess
import sys
from rebuild import BASE, HERE, TAGS, Target, a, batch, compare, refs, sha, source, uw


def build(lib, out):
    out.mkdir(exist_ok=True)
    group = a.GROUPS.read_text(encoding="utf-8")
    group = group[group.index("#[cfg(not(small_payload))]"):group.index("#[inline(never)]")]
    (out/"groups.rs").write_text(group+(BASE/"group.rs").read_text(encoding="utf-8"), encoding="utf-8")
    (out/"token.rs").write_bytes(Path("research/work-items/RE-004-token-annotation-115/annotation.rs").read_bytes())
    key = "0x3d1d470"
    model = source(False, batch(key))
    begin = model.index("#[repr(C)]\npub struct Root3d1d470")
    end = model.find("#[repr(C)]", begin+1)
    row = model[begin:end if end >= 0 else None]
    tag = TAGS["0x64785d0"]
    template = f"Owned<[u64; 14], {tag}>"
    assert row.count(template) == 1
    updated = row.replace(template, "Option<Annotation>")
    wrapper = (HERE/"optional.rs").read_text(encoding="utf-8")
    (out/"optional.rs").write_text(wrapper+"\n"+model[:model.index("#[repr(C)]\npub struct Root")]+updated, encoding="utf-8")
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
    archive = json.loads((HERE/"census.json").read_text(encoding="utf-8"))
    record, = [r for r in archive["records"] if r["start"] == 0x3d1d470]
    defs = {name: (section, pos, size) for names, section, pos, size in obj.functions() for name in names}
    sec, pos, size = defs["visit_0x3d1d470"]
    code = obj.body(sec, pos, size)[0]
    assert sha(code) == record["source_body_sha256"]
    fields = obj.relocations(sec)
    assert len(fields) == len(record["relocations"])
    for r in record["relocations"]:
        kind, sym, add = fields[pos+r["offset"]]
        assert (kind, add) == (r["kind"], r["addend"])
    assert refs(t, record["start"], t.body(record["start"]))[346][1] == 0x64785d0
    table = fields[pos+346][1]
    _, _, table_sec, start, _ = obj.syms[table]
    assert obj.section(table_sec)[start:start+40] == t.read(0x64785d0, 40)
    kind, sym, add = obj.relocations(table_sec)[start]
    assert (kind, add) == (1, 0) and t.relative[0x64785d0] == 0x3d115f0
    drop = obj.symbol(sym)
    assert "Field$LT$core..option..Option$LT$optional..token..Annotation" in drop
    sc, off, n = defs[drop]
    code = obj.body(sc, off, n)[0]
    assert code.hex() == "31c0483b070f8100000000c3"
    kind, sym, add = obj.relocations(sc)[off+7]
    assert (kind, add) == (4, -4)
    inner = obj.symbol(sym)
    assert inner.endswith("E") and "drop_in_place$LT$optional..token..Annotation" in inner
    sc, off, n = defs[inner]
    actual = obj.body(sc, off, n)[0]
    rows = [dict(offset=k-off, kind=kind, width=4, addend=add)
            for k, (kind, sym, add) in sorted(obj.relocations(sc).items()) if off <= k < off+n]
    cmp = compare(actual, t.body(0x3d0bff0), rows)
    assert n == 189 and not cmp["relocation_qualified"]
    print("visitor", size, record["source_body_sha256"], "table", hex(0x64785d0), "drop", code.hex())
    print("inner negative", actual.hex(), rows, cmp["non_relocation_difference_offsets"])


if __name__ == "__main__":
    t = Target()
    assert __debug__ and sha(t.data) == a.SHA
    print("node #115", a.SHA)
    deps, out = map(Path, sys.argv[1:])
    build(deps/"reader/release/deps", out)
    check(t, out)
