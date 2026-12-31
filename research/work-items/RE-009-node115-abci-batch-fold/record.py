"""Static RE-009 comparison of the fold over the batches, 0x2706500 of #115, with a probe of three crates."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


parallel = load("parallel", "RE-009-node115-abci-batch-runner-parallel/record.py")
prior, runner = parallel.prior, parallel.runner
base, require, sha = prior.base, prior.require, prior.sha
CRATES = ("base", "up", "run")
UNITS, MODULES = 5, ((2, 60),)
FOLD = 0x2706500
TOKEN = "_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$8try_fold"
# Direct callees: #115 address and symbol token.
CODE = {
    0x2C766E0: "_ZN3run5admit",
    0x277E390: "core3ptr33drop_in_place$LT$base..Status$GT$",
    0x22EE150: "_ZN3run11by_priority",
    0x231B9C0: "alloc3vec16in_place_collect108_$LT$impl$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$",
    0x231B820: "alloc3vec16in_place_collect108_$LT$impl$u20$alloc..vec..spec_from_iter..SpecFromIter$LT$T$C$I$GT$",
    0x26C9020: "core5slice4sort6shared9smallsort25insertion_sort_shift_left",
    0x2775050: "core3ptr71drop_in_place$LT$alloc..vec..Vec$LT$$LP$up..Outcome$C$usize$RP$$GT$$GT$",
    0x277BAD0: "core3ptr56drop_in_place$LT$alloc..vec..Vec$LT$run..Checked$GT$$GT$",
    0x2777F90: "core3ptr101drop_in_place$LT$alloc..vec..in_place_drop..InPlaceDrop$LT$alloc..vec..Vec$LT$up..Outcome",
}
GOT = {
    0x64E6430: (0x3C3CFC0, "ext_gate"),
    0x64E6438: (0x4F3CDD0, "core5slice4sort6stable14driftsort_main"),
    0x64DF4C0: (0x1680CAB, "NtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"),
}
SORT = "            restore(done)\n"
CONTROLS = (
    ("status without a shared owner", "base", "    Shared { detail: std::sync::Arc<dyn std::any::Any + Send + Sync> } = 0x1a0,\n", ""),
    ("address not borrowed later", "run", "            borrow(&user);\n", ""),
    ("partition kept in a variable", "run", "let done: Vec<(Outcome, usize)> = by_priority(rows).into_iter()",
     "let rows = by_priority(rows);\n            let done: Vec<(Outcome, usize)> = rows.into_iter()"),
    ("sort made in the runner crate", "run", SORT,
     "            let mut done = done;\n            done.sort_by_key(|r| r.1);\n            done.into_iter().map(|r| r.0).collect()\n"),
    ("refused batch keeps its flag", "run", "Err(e) => { ok = false; drop(e) }", "Err(e) => drop(e)"),
)


def rustc(out, deps, change=None):
    """Compile the probe. `change` is (crate, old, new)."""
    shutil.rmtree(out, ignore_errors=True)
    (out / "thread").mkdir(parents=True)
    for name in CRATES:
        text = (HERE / "probe" / (name + ".rs")).read_text()
        if change and change[0] == name:
            require(text.count(change[1]) == 1, change[1])
            text = text.replace(change[1], change[2])
        if name == "run":
            require(text.count(parallel.ENTRY) == 1, "entry")
            calls = "".join("    black_box(fil%d::P);\n" % i for i in range(len(MODULES)))
            text = text.replace(parallel.ENTRY, parallel.ENTRY + calls)
            text += "".join(parallel.padding(i, *m) for i, m in enumerate(MODULES))
        (out / (name + ".rs")).write_text(text)
    extern = []
    for name in ("base", "up"):
        subprocess.run([*base.BASE, "-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=" + name, *extern, "--out-dir", out,
                        out / (name + ".rs")], cwd=base.ROOT, check=True)
        extern += ["--extern", "%s=%s" % (name, out / ("lib%s.rlib" % name))]
    for name in ("rayon", "tikv_jemallocator"):
        path, = deps.glob("lib%s-*.rlib" % name)
        extern += ["--extern", "%s=%s" % (name, path)]
    subprocess.run([*base.BASE, "-Clto=thin", "-Ccodegen-units=%d" % UNITS, "-Csave-temps", "-Crelocation-model=pie",
                    "--crate-type=staticlib", "-L", "dependency=%s" % deps, "-L", "dependency=%s" % out, *extern,
                    "--out-dir", out / "thread", out / "run.rs"], cwd=base.ROOT, check=True)
    return list(prior.functions(prior.load(out)))


def bind(target, plt, start, unit):
    """Resolve each field to its #115 destination and check that the probe names the same function there."""
    native, links, seen = target.body(start), [], {}
    for pos, kind, add, ref, *_ in unit[3]:
        va = start + pos - add + int.from_bytes(native[pos:pos + 4], "little", signed=True)
        row = dict(offset=pos, kind=kind, source_symbol=parallel.stable(ref), effective_va=hex(va))
        if kind == 9:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif va in CODE:
            require(kind == 4 and CODE[va] in ref, row)
        else:
            require(kind == 4 and ref == "_Unwind_Resume" and plt[va] == ref, row)
        # With its hash, each symbol has one destination. The two `from_iter` instances differ only in the hash.
        require(seen.setdefault(ref, va) == va, row)
        links.append(row)
    require(len(set(seen.values())) == len(seen), "two symbols at one destination")
    return links


def audit(out, deps, write):
    target = prior.Target()
    print("node #115", sha(target.data))
    plt, found, native = prior.imports(target), base.callers(target), target.body(FOLD)
    hits = {u[2]: u for u in rustc(out / "fold", deps) if TOKEN in u[1] and prior.qualifies(u[2], native, u[3])}
    require(len(hits) == 1, len(hits))
    unit, = hits.values()
    body, relocs = unit[2], prior.rows(unit[3])
    result = prior.compare(body, native, relocs)
    record = dict(symbol=parallel.stable(unit[1]), start=FOLD, end=FOLD + len(native), target_body_sha256=sha(native),
                  source_offset=0, source_length=len(body), source_body_sha256=sha(body), relocations=relocs,
                  links=bind(target, plt, FOLD, unit), comparison=result, direct_callers=[hex(c) for c in sorted(found.get(FOLD, ()))])
    print(hex(FOLD), len(native), "%d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]), len(record["links"]), "bound")
    made = []
    for label, *change in CONTROLS:
        every = [u for u in rustc(out / "control", deps, change) if TOKEN in u[1]]
        require(not any(prior.qualifies(u[2], native, u[3]) for u in every), label)
        made.append(dict(control=label, body_bytes=sorted({len(u[2]) for u in every})))
        require(made[-1]["body_bytes"], label)
        print("rejected", made[-1])
    sources = {name: sha((HERE / "probe" / (name + ".rs")).read_bytes()) for name in CRATES}
    data = dict(target_sha256=sha(target.data), source_sha256=sources, records=[record], controls=made)
    for name, content in (("bodies.bin", body), ("compiled.json", (json.dumps(data, indent=1, sort_keys=True) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    runner.dependencies(dest / "deps")
    audit(dest, dest / "deps/release/deps", args.write)
