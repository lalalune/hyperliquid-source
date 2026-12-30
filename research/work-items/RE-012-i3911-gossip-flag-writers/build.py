"""Use the established tuple program, changing only its boolean field representation."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-012-i3911-gossip-transfer-reports"
spec = importlib.util.spec_from_file_location("transfer_build", BASE / "build.py")
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)
q, tools = previous.q, previous.tools


def replace(text, source, target, n):
    if text.count(source) != n:
        raise ValueError("changed transfer input " + source)
    return text.replace(source, target)


def model():
    source = (BASE / "gossip.rs").read_text(encoding="utf-8")
    source = replace(source, "NodeIp, bool", "NodeIp, Flag", 6)
    return source + "\n" + (HERE / "flag.rs").read_text(encoding="utf-8")


def suite():
    tests = (BASE / "check.rs").read_text(encoding="utf-8")
    tests = replace(tests, "NodeIp, bool", "NodeIp, Flag", 3)
    for prefix, value, n in (("NodeIp(ip)", "flag", 3), ("ip()", "flag", 3),
                             ("NodeIp(ip)", "true", 2), ("NodeIp(ip)", "false", 1)):
        tests = replace(tests, f"{prefix}, {value}", f"{prefix}, Flag::from({value})", n)
    return tests + "\n" + (HERE / "check.rs").read_text(encoding="utf-8")


def compile_node(p, args, dest, *, tests, ordinary=False, direct=False):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    (src / "diag.rs").write_text(model(), encoding="utf-8")
    if tests:
        (dest / "main.rs").write_text(suite(), encoding="utf-8")
    else:
        text = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        text = tools.replace_once(text, "fn main() {", "fn main() {\n    node::diag::retain();")
        (dest / "main.rs").write_text(text, encoding="utf-8")
    options = [*args, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    extra = ["--cfg", "ordinary"] if ordinary else []
    if direct:
        extra.extend(["--cfg", "direct_bool"])
    subprocess.run([*options, *extra, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    if tests:
        options.append("--test")
    return [*options, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]


def exercise(live, reference):
    (live / "runtime.jsonl").write_bytes(reference)
    q.run_tests(live)
    if (live / "greetings.jsonl").read_bytes() != reference:
        raise ValueError("runtime and fixed greeting writer")
    return (live / "events.jsonl").read_bytes()


def main():
    import runtime_greetings
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        greetings = runtime_greetings.run(out)
        p = q.stream.prepare(out)
        print("Stock Serde and ordinary scalar booleans", flush=True)
        stock = out / "standard"
        first = previous.libraries(out, p, "std")
        opts = compile_node(p, first, stock, tests=True, ordinary=True, direct=True)
        q.link(stock, opts, stock / "live")
        expected = exercise(stock / "live", greetings)
        print("One-element copies and the existing transfer formatter", flush=True)
        previous.specialize(p)
        libs = previous.libraries(out, p, "")
        src = out / "specialized"
        opts = compile_node(p, libs, src, tests=True)
        live = previous.optimized(src, opts, out / "test")
        rows = exercise(live, greetings)
        if rows != expected:
            raise ValueError("changed event stream")
        if args.repeat:
            other = out / "program"
            opts = compile_node(p, libs, other, tests=False)
            retained = previous.optimized(other, opts, out / "retained")
        if args.controls:
            plain = out / "control"
            opts = compile_node(p, libs, plain, tests=False, direct=True)
            control = previous.optimized(plain, opts, out / "scalar")
        # Complete the builds before the reference image is opened.
        import verify_flags as check
        print("identical output", len(rows), check.r.sha(rows))
        sources = check.origins()
        data, doc = check.inspect(live, sources)
        if args.repeat:
            check.require((data, doc) == check.inspect(retained, sources), "retained link drift")
            print("test and retained links agree")
        if args.controls:
            old_data, old_doc = check.prior.inspect(control)
            check.require(old_data == (BASE / "bodies.bin").read_bytes(), "scalar objects changed")
            check.require(json.loads(json.dumps(old_doc)) == check.archived(), "scalar records changed")
            print("direct scalar control reproduces all three earlier misses")
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
