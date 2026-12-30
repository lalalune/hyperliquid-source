"""Offline Rust reconstruction of #115 connection reports."""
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
    mark = "    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error>;"
    methods = (HERE / "trait.rs").read_text(encoding="utf-8")
    text = tools.replace_once(trait.read_text(encoding="utf-8"), mark, mark + "\n" + methods)
    trait.write_text(text + "\n#[doc(hidden)] pub use self::impls::format_u8;\n", encoding="utf-8")
    path = core / "impls.rs"
    text = tools.replace_once(path.read_text(encoding="utf-8"), "fn format_u8(mut n:", "#[doc(hidden)] pub fn format_u8(mut n:")
    ipv4 = "impl Serialize for net::Ipv4Addr {"
    path.write_text(tools.replace_once(text, ipv4, ipv4 + " #[inline]"), encoding="utf-8")
    js = p / "vendor/serde_json-1.0.154/src/ser.rs"
    lines = js.read_text(encoding="utf-8").splitlines(keepends=True)
    if lines[61].strip() or lines[309].strip() or "self.serialize_seq(Some(len))" not in lines[307]:
        raise ValueError("unexpected serde_json source")
    lines[61] = 'include!("address.rs");\n'
    lines[309] = "    tagged_method!();\n"
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    for n, attr, name in ((2069, "#[inline]", "format_escaped_str"),
                          (2079, "#[inline] #[doc(hidden)] pub", "format_escaped_str_contents")):
        marker = "fn " + name + "<W, F>"
        lines[n-1] = tools.replace_once(lines[n-1], marker, attr + " " + marker)
    js.write_text("".join(lines), encoding="utf-8")
    shutil.copyfile(HERE / "address.rs", js.with_name("address.rs"))
    base = p / "base/src/records.rs"
    base.write_text(base.read_text(encoding="utf-8") + "\n" + (HERE / "retain.rs").read_text(encoding="utf-8"), encoding="utf-8")


def libs(out, p, prefix):
    deps = tools.deps(out, p)
    return q.base_args(p, deps, [], out / (prefix + "base"))


def build(p, common, folder, *, tests, ordinary=False, threshold=200):
    folder.mkdir()
    src = folder / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "connection.rs", src / "diag.rs")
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
    subprocess.run([*args, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", *flags, "src/lib.rs"], cwd=folder, check=True)
    link = [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]
    if ordinary:
        link.extend(["--cfg", "ordinary"])
    if tests:
        link.append("--test")
    subprocess.run([*link, "main.rs"], cwd=folder, check=True)
    if tests:
        q.run_tests(folder)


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
            check.require(len(raw) != len(check.r.body(row)), "default line extent")
        else:
            check.require(len(before) != len(check.r.body(clock)) and
                          check.r.sha(raw) == rows[row]["source_body_sha256"], "low threshold control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        out = Path(temp)
        p = q.stream.prepare(out)
        print("Stock Serde, ordinary tuples", flush=True)
        first = libs(out, p, "ordinary_")
        build(p, first, out / "stock", tests=True, ordinary=True)
        print("Typed address reports", flush=True)
        specialize(p)
        common = libs(out, p, "")
        build(p, common, out / "tested", tests=True)
        if args.repeat:
            build(p, common, out / "second", tests=False)
        if args.controls:
            build(p, common, out / "default", tests=False, threshold=None)
            build(p, common, out / "low", tests=False, threshold=100)
        rows = (out / "tested/addresses.jsonl").read_bytes()
        if rows != (out / "stock/addresses.jsonl").read_bytes():
            raise ValueError("different output for ordinary and typed reports")
        # Neither compilation nor the Rust tests take node data as input.
        import check_rows as check
        print("identical output", len(rows), check.r.sha(rows))
        data, doc = check.inspect(out / "tested")
        if args.repeat:
            check.require((data, doc) == check.inspect(out / "second"), "second compilation differs")
            print("second compilation agrees")
        if args.controls:
            for name in ("default", "low"):
                controls(out / name, name, check, doc)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
