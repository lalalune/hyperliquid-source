"""RE-008 #3928. Rebuild restore and both collections in the same compilation."""
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE/"census.py"))
V, lib, check = P["V"], P["lib"], P["check"]
COLLECT = Path("research/work-items/RE-008-staking-restore-collect-3d6eee0")
COL = 0x3d6eee0
lib.PLAN[0x455a9e0] = [lib.CMP]*5
DROP = 0x392ea10
lib.DOWN[lib.DOWN.index("-Cllvm-args=-import-instr-limit=50")] = "-Cllvm-args=-import-instr-limit=150"
lib.DOWN.append("-Cllvm-args=-inline-threshold=250")


def source():
    # Reuse the borrowed tree model, with the same 72-byte iterator
    # wrapper projecting the key out of each unit-valued map entry.
    more = (COLLECT/"probe.rs").read_text()
    more = more[more.index("#[repr(C)]"):more.index("#[cfg(test)]")]
    more = more[:more.index("#[unsafe(no_mangle)]")] + more[more.index("pub struct Keys"):]
    more = more.replace("std::collections::btree_set::Iter<'a, Key>",
                        "std::collections::btree_map::Iter<'a, Key, ()>")
    more = more.replace("self.0.next()", "self.0.next().map(|(k, _)| k)")
    s = P["projection"]().replace("s.jailed.iter().map(|(key, _)| key)", "Keys(s.jailed.iter())")
    s = s.replace("pub struct State {", "pub struct State<'a> {")
    s = s.replace("retired: L1Map<Key, [u64; 4]>", "retired: Retirements<'a>")
    s = s.replace("s.retired.get(k).is_none()", "!s.retired.contains(k)")
    return s + "\nuse std::collections::VecDeque;\n" + more


def compare(node, frames, up, src):
    fs, tables = lib.build(up, src)
    fn, = fs["restore"]
    raw, target, fields, refs, data, init, path = V["references"](node, frames, fn)
    P["verify_body"](raw, fields, target)
    caller = dict(frame=frames[V["BASE"]], source=raw.hex(), fields=fields, data=data,
                  initializer=init.data().hex(), path=path.decode(),
                  cfi=lib.cfi(node, frames[V["BASE"]], fn))
    active = lib.compare(node, frames, V["PLAN"][0], lib.follow(fs, fn, refs[V["PLAN"][0]]))
    helpers = V["helpers"](node, frames, fs, fn, refs, tables)
    collect = lib.follow(fs, fn, refs[COL])
    step = 0x37c5980
    plan = [step, 0x4230920, step, lib.MALLOC, step, step, lib.CMP, 0x35bdfb0,
            0x455a9e0, 0x43bd910, lib.ERR, lib.FREE, lib.RESUME]
    names = ["Keys$u20$as", "8call_mut17", "Keys$u20$as", "_rjem_malloc", "Keys$u20$as",
             "Keys$u20$as", "memcmp", "4find17", "binary_search_by", "do_reserve_and_handle",
             "handle_error", "_rjem_sdallocx", "_Unwind_Resume"]
    rows = V["compare_helper"](node, frames, COL, collect, plan,
                               [4, 4, 4, 9, 4, 4, 9, 4, 4, 4, 9, 9, 4], names)
    children = {}
    for r, va in zip(rows["relocations"], plan, strict=True):
        if r["kind"] == 4 and va != lib.RESUME:
            child = lib.follow(fs, collect, r)
            check(children.setdefault(va, child) is child, "same iterator step")
    for va in (0x455a9e0, 0x43bd910):
        helpers.append(lib.compare(node, frames, va, children[va]))
    gaps = {hex(va): [f[3].data_size, frames[va]["end"]-va] for va, f in children.items()}
    drop = lib.follow(fs, fn, refs[DROP])
    rel = lib.fields(drop)
    dest = [lib.FREE]*4 + [0x646ebc0, 0x64df830]
    check([r["kind"] for r in rel] == [9]*4+[2, 9] and
          all("_rjem_sdallocx" in r["symbol"] for r in rel[:4]) and
          "unwrap_failed" in rel[-1]["symbol"], "drop operands")
    for r, va in zip(rel, dest, strict=True):
        r["destination"] = hex(va)
    placed = lib.place(drop[3].data(), DROP, 845, rel, dest)
    text = node.read(DROP, 845)
    diff = [i for i, (x, y) in enumerate(zip(placed, text)) if x != y]
    check(diff == [67, 68, 69, 70, 72, 73, 74, 500, 501, 502, 503, 505, 506, 507], "drop gap")
    for i in (67, 500):
        check(text[i:i+8].hex() == "4889dfb800000000" and
              placed[i:i+8].hex() == "b8000000004889df", "order of moves")
    gap = dict(frame=frames[DROP], source=drop[3].data().hex(), target=text.hex(), diff=diff,
               locations=V["literals"](node, drop, tables, rel), fields=rel, placed=placed.hex(),
               cfi=lib.cfi(node, frames[DROP], drop))
    return dict(caller=caller, active=active, collector=rows, helpers=helpers, drop=gap, children=gaps)


def main():
    node, frames = V["inputs"]()
    up, src = (V["OLD"]/"bridge.rs").read_text(), source()
    result = compare(node, frames, up, src)
    check(result == compare(node, frames, up, src), "repeat")
    result.update(node=V["DIGEST"], bridge_sha256=lib.sha(up.encode()),
                  source_sha256=lib.sha(src.encode()), flags=lib.DOWN)
    out = HERE/"linked.json"
    if sys.argv[1:] == ["--write"]:
        out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    check(json.loads(out.read_text()) == result, "retained result")
    print(result["node"])
    print("Two identical builds. 0x3c374e0 placed 706, 0x451d9a0 placed 425.")
    print("0x3d6eee0", result["collector"]["equal"], "raw, 882 placed, 13 shifted fields rejected")
    print("Collector callees", result["children"])
    print("0x392ea10 unmatched, offsets", result["drop"]["diff"])
    with lib.tempfile.TemporaryDirectory(dir="work") as tmp:
        body = src[src.index("use std::collections::BTreeSet;"):].replace("use std::collections::VecDeque;", "")
        (Path(tmp)/"cases.rs").write_text(up+body+(HERE/"combined.rs").read_text())
        lib.subprocess.run(lib.RUST+["cases.rs"], cwd=tmp, check=True)
        print(lib.subprocess.check_output(["./cases"], cwd=tmp, text=True).strip())


if __name__ == "__main__":
    main()
