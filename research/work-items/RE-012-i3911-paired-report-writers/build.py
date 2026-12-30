"""Offline comparison of the borrowed and inline report paths for #115."""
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


def specialize(p):
    # Start from the clocked query probe. Retain its ordinary three-field
    # trait fallback for the existing source, and use the pair methods here.
    q.specialize(p)
    core = p / "vendor/serde_core-1.0.229/src/ser"
    trait = core / "mod.rs"
    original = (PREV / "trait.rs").read_text(encoding="utf-8")
    extra = (HERE / "trait.rs").read_text(encoding="utf-8")
    text = q.tools.replace_once(trait.read_text(encoding="utf-8"), original, original + "\n" + extra)
    trait.write_text(text + "\n#[doc(hidden)] pub use self::impls::format_u8;\n", encoding="utf-8")
    functions = core / "impls.rs"
    text = q.tools.replace_once(functions.read_text(encoding="utf-8"), "fn format_u8(mut n:",
                                "#[doc(hidden)] pub fn format_u8(mut n:")
    ipv4 = "impl Serialize for net::Ipv4Addr {"
    functions.write_text(q.tools.replace_once(text, ipv4, ipv4 + " #[inline]"), encoding="utf-8")
    shutil.copyfile(HERE / "tagged.rs", p / "vendor/serde_json-1.0.154/src/tagged.rs")


def compile_node(p, libs, dest, *, ordinary=False, tests=False):
    dest.mkdir()
    source = dest / "src"
    shutil.copytree(p / "node/src", source)
    lib = source / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    code = (PREV / "query.rs").read_text(encoding="utf-8") + "\n" + (HERE / "pairs.rs").read_text(encoding="utf-8")
    (source / "diag.rs").write_text(code, encoding="utf-8")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        (dest / "main.rs").write_text(q.tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain_pairs();"), encoding="utf-8")
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    opts = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*args, *opts, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    if tests:
        args.append("--test")
    return [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]


def controls(folder, name, check):
    """Identify both control rows from clocked caller relocations."""
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    sizes = []
    for tag in ("query", "address"):
        (caller, section), = [v for n, vs in funcs.items() if f"4diag{len(tag)}{tag}17h" in n for v in vs]
        writer, = [check.p.symbol(caller.symbol(i)) for kind, i, add in
                   caller.relocations(section).values() if kind == 4 and add == -4 and
                   "records3put" in caller.symbol(i)]
        (obj, idx), = funcs[writer]
        body = obj.section(idx)
        symbols = [obj.symbol(i) for _, i, _ in obj.relocations(idx).values()]
        count = sum("12begin_tagged" in s for s in symbols)
        print("control", name, tag, len(body), check.r.sha(body), "header calls", count)
        if name == "default":
            check.require(count == 1, "expected separate header")
        sizes.append(len(body))
    check.require(sizes == {"pilot": [1089, 1088], "default": [707, 669]}[name], "control extent")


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
        print("Ordinary pairs with standard Serde and serde_json", flush=True)
        deps = q.tools.deps(out, p)
        first = q.base_args(p, deps, q.stream.hex_library(deps, out / "stock_hex"), out / "stock_base")
        stock = out / "stock"
        stock_args = compile_node(p, first, stock, ordinary=True, tests=True)
        q.link(stock, stock_args, stock / "test")
        q.run_tests(stock / "test")
        print("Borrowed and inline pairs", flush=True)
        specialize(p)
        deps = q.tools.deps(out, p)
        libs = q.base_args(p, deps, q.stream.hex_library(deps, out / "hex"), out / "base")
        source = out / "entry"
        common = compile_node(p, libs, source, tests=True)
        # The local test crate is already main.rs with --test in common.
        # Never substitute the prior packet's check.rs.
        live = q.optimized(source, common, out / "typed", tests=False)
        q.run_tests(live)
        if args.repeat:
            source2 = out / "node"
            other = compile_node(p, libs, source2)
            repeated = q.optimized(source2, other, out / "comparison", tests=False)
        if args.controls:
            q.link(source, common, out / "default")
        # No compiler command reads the captured node or the link maps.
        import verify_pairs as check
        for file in ("queries.jsonl", "addresses.jsonl"):
            rows = (live / file).read_bytes()
            check.require(rows == (stock / "test" / file).read_bytes(), "different output in " + file)
            print("identical output", file, len(rows), check.r.sha(rows))
        data, doc = check.inspect(live, out / "typed/pilot/decisions.log")
        if args.repeat:
            second = check.inspect(repeated, out / "comparison/pilot/decisions.log")
            check.require((data, doc) == second, "retained link differs from test link")
            print("second compilation agrees")
        if args.controls:
            controls(out / "default", "default", check)
            controls(out / "typed/pilot", "pilot", check)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
