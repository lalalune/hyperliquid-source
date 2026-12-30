"""Rebuild the block and transaction report in Linux node #115."""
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
spec = importlib.util.spec_from_file_location("paired_build", PAIR / "build.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
q, tools = pair.q, pair.q.tools


def model():
    """Reuse the timestamp and byte formatters from the tested query writer."""
    query = (pair.PREV / "query.rs").read_text(encoding="utf-8")
    head = query[:query.index("#[repr(transparent)]")]
    head = tools.replace_once(head, "Stamp(NaiveDateTime);", "Stamp(pub NaiveDateTime);")
    small = query[query.index("// Retain a second"):query.index("pub fn retain()")]
    return "\n".join((head, small, (HERE / "reports.rs").read_text(encoding="utf-8")))


def specialize(p):
    # Extend only disposable copies of the pinned crates. No source line
    # changes before the formatter's checked panic locations.
    pair.specialize(p)
    core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
    methods = tools.replace_once(core.read_text(encoding="utf-8"), (PAIR / "trait.rs").read_text(encoding="utf-8"),
                                 (HERE / "trait.rs").read_text(encoding="utf-8"))
    core.write_text(methods, encoding="utf-8")
    js = p / "vendor/serde_json-1.0.154/src/ser.rs"
    shutil.copyfile(HERE / "tagged.rs", js.with_name("tagged.rs"))
    # Retain another user of the I/O error cleanup, as in the socket probe.
    js.write_text(js.read_text(encoding="utf-8") + """
#[doc(hidden)]
#[inline(never)]
pub fn discard<T>(value: T) { drop(value); }
""", encoding="utf-8")


def libs(out, p, key):
    deps = tools.deps(out, p)
    extra = q.stream.hex_library(deps, out / (key + "hex"))
    return q.base_args(p, deps, extra, out / (key + "base"))


def compile_node(p, libs, dest, *, tests, ordinary=False):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8")+"\npub mod diag;\n", encoding="utf-8")
    (src / "diag.rs").write_text(model(), encoding="utf-8")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        (dest / "main.rs").write_text(tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    flags = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*args, *flags, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    return [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
            *(["--test"] if tests else [])]


def replay(src, args):
    # Use remarks from this compilation. Retain the shared key formatter,
    # timestamp, escaping and ordinary line writer as separate calls.
    trace = q.link(src, args, src / "pilot", [
        "-Cllvm-args=-pass-remarks=inline -inline-threshold=18000 -inline-cold-callsite-threshold=560"
    ], capture=True)
    pattern = re.compile(r"'([^']+)' inlined into '([^']+)'")
    selected = []
    for line in trace.splitlines():
        hit = pattern.search(line)
        if not hit or "7records3put" not in hit[2]:
            continue
        if any(s in hit[1] for s in ("group_start17h", "Liner4text17h")):
            selected.append(line)
    if not any("group_start17h" in s for s in selected):
        raise ValueError("missing list decision")
    profile = src / "selected.log"
    profile.write_text("".join(line+"\n" for line in selected), encoding="utf-8")
    dest = src / "live"
    q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile}"])
    return dest


def controls(folder, mode, check):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    (obj, sec), = [code for key, entries in funcs.items() if "4diag11received_at17h" in key
                   for code in entries]
    callee, = [check.p.symbol(obj.symbol(i)) for rel, i, add in obj.relocations(sec).values()
               if rel == 4 and add == -4 and "records3put" in obj.symbol(i)]
    (owner, index), = funcs[callee]
    body = owner.section(index)
    print("control", mode, "received", len(body), check.r.sha(body))
    check.require(len(body) != len(check.r.body(check.WRITER)), "control extent")


def exercise(live, records, oracle):
    (live / "observed.tsv").write_bytes(records)
    q.run_tests(live)
    files = [(live / file).read_bytes() for file in ("recorded.jsonl", "boundaries.jsonl")]
    if files[0] != oracle:
        raise ValueError("independent trace oracle")
    return files


def main():
    import observe
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        data = observe.observe(out)
        oracle = observe.expected(data)
        if data != (HERE / "observed.tsv").read_bytes():
            raise ValueError("saved observer output changed")
        p = q.stream.prepare(out)
        print("Stock tuples and formatters", flush=True)
        stock = out / "standard"
        opts = compile_node(p, libs(out, p, "std"), stock, ordinary=True, tests=True)
        q.link(stock, opts, stock / "live")
        normal = exercise(stock / "live", data, oracle)
        print("Typed reports", flush=True)
        specialize(p)
        shared = libs(out, p, "")
        src = out / "primary"
        options = compile_node(p, shared, src, tests=True)
        live = replay(src, options)
        rows = exercise(live, data, oracle)
        if normal != rows:
            raise ValueError("stock tuple output changed")
        if args.repeat:
            second = out / "retained"
            link = compile_node(p, shared, second, tests=False)
            other = replay(second, link)
        if args.controls:
            q.link(src, options, src / "default")
        # Neither compilation nor the choice trace reads the target image.
        import verify_groups as check
        for label, data in zip(("recorded", "boundaries"), rows, strict=True):
            print("identical output", label, data.count(b"\n"), len(data), check.r.sha(data))
        blob, miss, doc = check.inspect(live, src / "selected.log")
        if args.repeat:
            check.require((blob, miss, doc) == check.inspect(other, second / "selected.log"),
                          "retained link changed")
            print("test and retained programs agree")
        if args.controls:
            controls(src / "default", "default", check)
            controls(src / "pilot", "pilot", check)
    files = {"bodies.bin": blob, "writer.bin": miss,
             "records.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
