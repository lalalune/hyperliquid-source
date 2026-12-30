"""Offline rebuild of the clocked latency line in a temporary workspace."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-008-i3926-query-writers"
SPEC = importlib.util.spec_from_file_location("query_build", PREV / "build.py")
q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(q)
tools = q.tools


def specialize(p):
    # Retain the separate collection and timestamp calls in this probe.
    # Both changes affect one attribute in a temporary copy only.
    for module, n, token in (
        ("serde_core-1.0.229/src/ser/mod.rs", 1296, "fn collect_seq<I>"),
        ("serde_json-1.0.154/src/ser.rs", 410, "fn collect_str<T>"),
    ):
        path = p / "vendor" / module
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        lines[n-1] = tools.replace_once(lines[n-1], token, "#[inline(never)] " + token)
        path.write_text("".join(lines), encoding="utf-8")


def libraries(out, p, prefix):
    deps = tools.deps(out, p)
    extra = q.stream.hex_library(deps, out / (prefix + "hex"))
    return q.base_args(p, deps, extra, out / (prefix + "base"))


def build(p, args, dest, *, tests, flags=(), units=5):
    dest.mkdir()
    source = dest / "src"
    shutil.copytree(p / "node/src", source)
    lib = source / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "latency.rs", source / "diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        text = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        text = tools.replace_once(text, "fn main() {", "fn main() {\n    node::diag::retain();")
        (dest / "main.rs").write_text(text, encoding="utf-8")
    subprocess.run([*args, *flags, "--crate-name=node", "--crate-type=rlib", "-Clinker-plugin-lto",
                    f"-Ccodegen-units={units}", "src/lib.rs"], cwd=dest, check=True)
    link = [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]
    if tests:
        link.append("--test")
    subprocess.run([*link, *flags, "main.rs"], cwd=dest, check=True)
    if tests:
        q.run_tests(dest)


def controls(folder, check):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    (obj, sec), = [v for n, vs in funcs.items() if "4diag7latency17h" in n for v in vs]
    name, = [check.p.symbol(obj.symbol(i)) for kind, i, add in obj.relocations(sec).values()
             if kind == 4 and add == -4 and "records3put" in obj.symbol(i)]
    (writer, index), = funcs[name]
    body = writer.section(index)
    print("direct iterator", len(body), check.r.sha(body), "target", len(check.r.body(check.ROW)))
    check.require(len(body) == 819 and len(check.r.body(check.ROW)) == 803, "iterator control")
    (obj, sec), = [v for n, vs in funcs.items() if "diag..Ema$u20$as" in n for v in vs]
    source = obj.section(sec)
    target = check.r.body(check.FLOAT)
    fields = sorted(obj.relocations(sec))
    check.require(fields == check.q.offsets(check.FLOAT) and len(source) == len(target) == 230,
                  "number control extents")
    changed = [i for i in range(len(source)) if source[i] != target[i] and
               not any(off <= i < off+4 for off in fields)]
    print("direct f64", len(source), check.r.sha(source), "different fixed bytes", changed)
    check.require(changed == list(range(11, 23)), "number control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as root:
        out = Path(root)
        p = q.stream.prepare(out)
        print("Stock Serde, direct iteration and primitive f64", flush=True)
        baseline = libraries(out, p, "stock_")
        ordinary = ["--cfg", "ordinary"]
        build(p, baseline, out / "stock", tests=True, flags=ordinary)
        print("Ordered traversal and measurement newtype", flush=True)
        specialize(p)
        libs = libraries(out, p, "")
        live = out / "live"
        build(p, libs, live, tests=True)
        if args.repeat:
            build(p, libs, out / "retained", tests=False)
        if args.controls:
            build(p, libs, out / "control", tests=False, flags=ordinary)
            print("Debug assertions including duplicate rejection", flush=True)
            build(p, libs, out / "debug", tests=True, flags=["-Cdebug-assertions=yes"])
        # Compile and execute the independent tests before opening the reference ELF.
        import check_link as check
        for file in ("rings.jsonl", "trees.jsonl", "exponents.jsonl"):
            rows = (live / file).read_bytes()
            check.require(rows == (out / "stock" / file).read_bytes(), "different output in " + file)
            if args.controls:
                check.require(rows == (out / "debug" / file).read_bytes(), "debug output in " + file)
            print("identical output", file, len(rows), check.r.sha(rows))
        check.calls()
        data, doc = check.inspect(live)
        if args.repeat:
            check.require((data, doc) == check.inspect(out / "retained"), "second compilation differs")
            print("second compilation agrees")
        if args.controls:
            controls(out / "control", check)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
