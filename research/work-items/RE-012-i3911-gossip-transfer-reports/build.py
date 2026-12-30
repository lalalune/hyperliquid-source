"""Compile the #115 gossip diagnostics and exercise the exact link being measured."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = HERE.parent / "RE-012-i3911-paired-report-writers"
SPEC = importlib.util.spec_from_file_location("pair_build", PAIR / "build.py")
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)
q, tools = pair.q, pair.q.tools


def specialize(p):
    # Reuse the clocked IPv4 setup, replacing only its private tuple methods.
    pair.specialize(p)
    core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
    methods = tools.replace_once(core.read_text(encoding="utf-8"), (PAIR / "trait.rs").read_text(encoding="utf-8"),
                                 (HERE / "trait.rs").read_text(encoding="utf-8"))
    core.write_text(methods, encoding="utf-8")
    shutil.copyfile(HERE / "tagged.rs", p / "vendor/serde_json-1.0.154/src/tagged.rs")


def libraries(out, p, prefix):
    deps = tools.deps(out, p)
    return q.base_args(p, deps, [], out / (prefix+"base"))


def compile_node(p, args, dest, *, tests, ordinary=False):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "gossip.rs", src / "diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        text = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        text = tools.replace_once(text, "fn main() {", "fn main() {\n    node::diag::retain();")
        (dest / "main.rs").write_text(text, encoding="utf-8")
    options = [*args, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    extra = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*options, *extra, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    if tests:
        options.append("--test")
    return [*options, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]


def trace(src, args, dest, normal, cold, prior=None):
    opts = f"-pass-remarks=inline -inline-threshold={normal} -inline-cold-callsite-threshold={cold}"
    if prior:
        opts += f" -cgscc-inline-replay={prior}"
    output = q.link(src, args, dest, ["-Cllvm-args=" + opts], capture=True)
    # Keep the complete line for each selected positive compiler remark.
    pattern = re.compile(r"'([^']+)' inlined into '([^']+7records3put17h[^']+)'")
    result = []
    for line in output.splitlines():
        pair = pattern.search(line)
        if pair:
            result.append((pair[1].split("17h")[0], pair[2], line))
    return result


def optimized(src, args, out):
    out.mkdir()
    primary = trace(src, args, out / "pilot", 410, 115)
    owners = [name for helper, name, _ in primary if helper.endswith("12begin_tagged")]
    if len(owners) != 7 or len(set(owners)) != 7:
        raise ValueError(f"expected seven separate label callers, got {len(owners)}")
    selected = [line for helper, name, line in primary if name in owners and
                helper.endswith(("12begin_tagged", "4text", "17extend_from_slice", "18format_escaped_str"))]
    first = out / "first.log"
    first.write_text("\n".join(selected) + "\n", encoding="utf-8")
    second = trace(src, args, out / "strings", 200, 200, first)
    strings = [(name, line) for helper, name, line in second
               if name in owners and helper.endswith("18format_escaped_str")]
    if len(strings) != 2 or strings[0][0] == strings[1][0]:
        raise ValueError("expected two error text decisions")
    print("labels", len(owners), "first choices", len(selected), "terminal strings", len(strings))
    profile = out / "profile.log"
    profile.write_text(first.read_text(encoding="utf-8") + "".join(line+"\n" for _, line in strings), encoding="utf-8")
    dest = out / "live"
    q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile}"])
    return dest


def controls(src, args, out, check):
    # These links are inspected as control objects only.
    q.link(src, args, out / "no_trace")
    first = out / "retained/first.log"
    q.link(src, args, out / "labels", [f"-Cllvm-args=-cgscc-inline-replay={first}"])
    for name in ("no_trace", "labels"):
        folder = out / name
        funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
        sizes = {}
        for entry, (_, a, *_) in check.CASES.items():
            (obj, sec), = [item for n, entries in funcs.items() if f"4diag{len(entry)}{entry}17h" in n
                           for item in entries]
            writer, = [check.p.symbol(obj.symbol(i)) for kind, i, add in obj.relocations(sec).values()
                       if kind == 4 and add == -4 and "records3put" in obj.symbol(i)]
            (owner, idx), = funcs[writer]
            body = owner.section(idx)
            sizes[entry] = len(body)
            print("control", name, entry, len(body), check.r.sha(body), "target", len(check.r.body(a)))
        check.require(all(sizes[k] != len(check.r.body(check.CASES[k][1])) for k in check.ERRORS),
                      "missing terminal string control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        p = q.stream.prepare(out)
        print("Ordinary tuples", flush=True)
        first = libraries(out, p, "stock_")
        stock = out / "ordinary"
        options = compile_node(p, first, stock, ordinary=True, tests=True)
        q.link(stock, options, out / "baseline")
        q.run_tests(out / "baseline")
        print("Typed reports", flush=True)
        specialize(p)
        libs = libraries(out, p, "")
        source = out / "app"
        common = compile_node(p, libs, source, tests=True)
        live = optimized(source, common, out / "test")
        q.run_tests(live)
        if args.repeat or args.controls:
            src = out / "node"
            link = compile_node(p, libs, src, tests=False)
            retained = optimized(src, link, out / "retained")
        rows = (live / "events.jsonl").read_bytes()
        if rows != (out / "baseline/events.jsonl").read_bytes():
            raise ValueError("standard and specialized outputs differ")
        # Both executions precede the first target read.
        import match_gossip as check
        from census_check import audit
        print("identical output", len(rows), check.r.sha(rows))
        audit(check.r)
        data, doc = check.inspect(live)
        if args.repeat or args.controls:
            check.require((data, doc) == check.inspect(retained), "retained link changed")
            print("second compilation agrees")
        if args.controls:
            controls(src, link, out, check)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
