"""Offline Rust reconstruction of #115 address reports."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ref = HERE.parent / "RE-008-i3926-query-writers/build.py"
spec = importlib.util.spec_from_file_location("query_build", ref)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
tools = q.tools


def specialize(p):
    # Work on a fresh copy. Keep source line numbers for measured locations.
    core = p / "vendor/serde_core-1.0.229/src/ser"
    trait = core / "mod.rs"
    trait.write_text(trait.read_text(encoding="utf-8") + "\n#[doc(hidden)] pub use self::impls::format_u8;\n", encoding="utf-8")
    path = core / "impls.rs"
    text = tools.replace_once(path.read_text(encoding="utf-8"), "fn format_u8(mut n:", "#[doc(hidden)] pub fn format_u8(mut n:")
    for typ in ("Ipv4Addr", "Ipv6Addr", "IpAddr", "SocketAddrV4", "SocketAddrV6", "SocketAddr"):
        mark = "impl Serialize for net::" + typ + " {"
        attr = "#[inline]" if typ == "Ipv4Addr" else "#[inline(always)]"
        text = tools.replace_once(text, mark, mark + " " + attr)
    path.write_text(text, encoding="utf-8")
    js = p / "vendor/serde_json-1.0.154/src/ser.rs"
    lines = js.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    for n, attr, name in ((2069, "#[inline]", "format_escaped_str"),
                          (2079, "#[inline] #[doc(hidden)] pub", "format_escaped_str_contents")):
        marker = "fn " + name + "<W, F>"
        lines[n-1] = tools.replace_once(lines[n-1], marker, attr + " " + marker)
    # Keep the ordinary I/O error destructor independently reachable in
    # the formatter compilation unit as well as in the file writer.
    js.write_text("".join(lines) + """
#[doc(hidden)]
#[inline(never)]
pub fn discard<E>(value: E) { drop(value); }
""", encoding="utf-8")
    retention = HERE.parent / "RE-012-i3911-connection-close-reports/retain.rs"
    base = p / "base/src/records.rs"
    base.write_text(base.read_text(encoding="utf-8") + "\n" + retention.read_text(encoding="utf-8"), encoding="utf-8")


def libs(out, p, prefix):
    deps = tools.deps(out, p)
    return q.base_args(p, deps, [], out / (prefix + "base"))


def build(p, common, folder, *, tests, ordinary=False, threshold=200, units=8):
    folder.mkdir()
    src = folder / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "reports.rs", src / "diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", folder / "main.rs")
    else:
        entry = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        text = tools.replace_once(entry, "fn main() {", "fn main() {\n    node::diag::retain();")
        (folder / "main.rs").write_text(text, encoding="utf-8")
    args = [*common, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    if ordinary:
        flags = ["--cfg", "ordinary"]
    elif threshold is None:
        flags = []
    else:
        flags = [f"-Cllvm-args=-inline-threshold={threshold} -inlinehint-threshold={threshold}"]
    subprocess.run([*args, "--crate-name=node", "--crate-type=rlib", f"-Ccodegen-units={units}",
                    "-Clinker-plugin-lto", *flags, "src/lib.rs"], cwd=folder, check=True)
    link = [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]
    if ordinary:
        link.extend(["--cfg", "ordinary"])
    if tests:
        link.append("--test")
    subprocess.run([*link, "main.rs"], cwd=folder, check=True)


def controls(folder, mode, check, doc):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    rows = {r["start"]: r for r in doc["records"]}
    for kind, (entry, clock, row, _) in check.CASES.items():
        name, = [n for n in funcs if f"4diag{len(entry)}{entry}17h" in n]
        (obj, sec), = funcs[name]
        callee, = [check.p.symbol(obj.symbol(i)) for k, i, add in obj.relocations(sec).values()
                   if k == 4 and add == -4 and "records3put" in obj.symbol(i)]
        (owner, idx), = funcs[callee]
        raw = owner.section(idx)
        before = obj.section(sec)
        print("control", mode, kind, len(before), len(raw), check.r.sha(before), check.r.sha(raw))
        if mode == "default":
            check.require(len(raw) != len(check.r.body(row)), "default row")
        else:
            check.require(len(before) != len(check.r.body(clock)) and
                          check.r.sha(raw) == rows[row]["source_body_sha256"], "single unit control")


def exercise(folder, records, oracle):
    (folder / "callbacks.tsv").write_bytes(records)
    q.run_tests(folder)
    actual = (folder / "admission.jsonl").read_bytes()
    if actual != oracle:
        raise ValueError("net-utils and admission rows disagree")
    return actual, (folder / "addresses.jsonl").read_bytes()


def main():
    import runtime
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        records, oracle = runtime.run(out)
        p = q.stream.prepare(out)
        print("Ordinary tuples and stock formatters", flush=True)
        stock = out / "stock"
        build(p, libs(out, p, "stock"), stock, tests=True, ordinary=True)
        expected = exercise(stock, records, oracle)
        print("Same tuples with shared formatters", flush=True)
        specialize(p)
        shared = libs(out, p, "typed")
        live = out / "live"
        build(p, shared, live, tests=True)
        result = exercise(live, records, oracle)
        if result != expected:
            raise ValueError("stock and specialized output differ")
        if args.repeat:
            again = out / "retained"
            build(p, shared, again, tests=False)
        if args.controls:
            build(p, shared, out / "default", tests=False, threshold=None)
            build(p, shared, out / "single", tests=False, units=1)
        # All builds finish before reading the target and previous comparisons.
        import verify_reports as check
        for label, data in zip(("admission", "addresses"), result, strict=True):
            print("identical output", label, data.count(b"\n"), len(data), check.r.sha(data))
        check.origins()
        data, doc = check.inspect(live)
        if args.repeat:
            check.require((data, doc) == check.inspect(again), "test and retained program differ")
            print("test and retained links agree")
        if args.controls:
            for name in ("default", "single"):
                controls(out / name, name, check, doc)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
