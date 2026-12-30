"""Compile the borrowed expiry record and run only the independent test executables."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
QUERY = HERE.parent / "RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("timeout_compiler", QUERY / "build.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
tools = q.tools


def specialize(p):
    # Keep one common timestamp formatter. Do not edit checked-in sources.
    path = p / "vendor/serde_json-1.0.154/src/ser.rs"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    path.write_text("".join(lines), encoding="utf-8")
    path = p / "base/src/records.rs"
    stock = """/// The line writer, for example 0x50e6e50.
#[inline(never)] pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let _ = serde_json::to_string(record).map(|mut text| liner.text(*now, &mut text));
}
"""
    path.write_text(tools.replace_once(path.read_text(encoding="utf-8"), stock, (HERE / "line.rs").read_text(encoding="utf-8")), encoding="utf-8")


def compile_model(p, libs, folder, *, tests=True, units=1, pre=False):
    folder.mkdir()
    src = folder / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8")+"\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "row.rs", src / "diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", folder / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        (folder / "main.rs").write_text(tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    flags = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    if not pre:
        flags.append("-Cllvm-args=-enable-load-pre=false")
    subprocess.run([*flags, "--crate-name=node", "--crate-type=rlib", f"-Ccodegen-units={units}",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=folder, check=True)
    args = [*flags, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]
    if tests:
        args.append("--test")
    live = folder / "live"
    q.link(folder, args, live)
    return live


def exercise(folder, source, expected):
    (folder / "input.bin").write_bytes(source)
    (folder / "expected.bin").write_bytes(expected)
    q.run_tests(folder)
    actual = (folder / "complete.jsonl").read_bytes()
    if actual != expected:
        raise ValueError("independent line oracle")
    return actual


def main():
    import fixture

    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true", help="also build the retained application")
    parser.add_argument("--controls", action="store_true", help="compare the default and 12-unit builds")
    parser.add_argument("--write", action="store_true", help="replace the two generated comparison files")
    args = parser.parse_args()
    if args.write and not (args.repeat and args.controls):
        parser.error("--write requires --repeat and --controls")
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        data, expected = fixture.fixture()
        p = q.stream.prepare(out)
        print("Stock Serde and String::push", flush=True)
        stock = q.base_args(p, tools.deps(out, p), [], out / "base-default")
        original = exercise(compile_model(p, stock, out / "stock", pre=True), data, expected)
        print("Prepared line with one node unit", flush=True)
        specialize(p)
        libs = q.base_args(p, tools.deps(out, p), [], out / "base-prepared")
        live = compile_model(p, libs, out / "test")
        lines = exercise(live, data, expected)
        if lines != original:
            raise ValueError("stock and prepared rows differ")
        if args.repeat:
            retained = compile_model(p, libs, out / "application", tests=False)
        if args.controls:
            controls = []
            for many, folder in ((False, "default-pre"), (True, "twelve")):
                print(folder, flush=True)
                link = compile_model(p, libs, out / folder, units=12 if many else 1, pre=not many)
                if exercise(link, data, expected) != lines:
                    raise ValueError("control changed emitted rows")
                controls.append((many, link))
        # No node image or comparison inputs are used during compilation.
        import verify_timeout as check

        print("identical rows", lines.count(b"\n"), len(lines), check.r.sha(lines))
        check.origins()
        raw, doc = check.inspect(live)
        if args.repeat:
            check.require((raw, doc) == check.inspect(retained), "retained and tested builds differ")
            print("retained and tested links agree")
        if args.controls:
            for many, link in controls:
                check.control(link, many=many)
    for name, contents in (("writer.bin", raw), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(contents)
        check.require(path.read_bytes() == contents, "compiled record drift " + name)
        print(check.r.sha(contents), name)


if __name__ == "__main__":
    main()
