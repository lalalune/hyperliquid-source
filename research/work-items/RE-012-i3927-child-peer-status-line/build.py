"""Offline comparison of the child-peer map writer and its ordered traversal."""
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
CORPUS = HERE.parent / "RE-012-node115-gossip-child-status"
SPEC = importlib.util.spec_from_file_location("pair_build", PAIR / "build.py")
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)
q, tools = pair.q, pair.q.tools


def specialize(p):
    pair.specialize(p)
    core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
    marker = "    fn collect_seq<I>"
    core.write_text(tools.replace_once(core.read_text(encoding="utf-8"), marker, "    #[inline(never)] fn collect_seq<I>"), encoding="utf-8")


def libs(out, p, prefix):
    return q.base_args(p, tools.deps(out, p), [], out / (prefix + "base"))


def compile_node(p, args, dest, *, tests=False, flags=()):
    dest.mkdir()
    src = dest / "src"
    shutil.copytree(p / "node/src", src)
    lib = src / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "report.rs", src / "diag.rs")
    if tests:
        shutil.copyfile(HERE / "check.rs", dest / "main.rs")
    else:
        main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
        (dest / "main.rs").write_text(tools.replace_once(
            main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    cc = [*args, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    subprocess.run([*cc, *flags, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=5",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    return [*cc, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
            *(["--test"] if tests else [])]


def replay(src, args, out):
    out.mkdir()
    text = q.link(src, args, out / "pilot",
                  ["-Cllvm-args=-pass-remarks=inline -inline-threshold=410"], capture=True)
    # Select one original compiler decision using the two Rust symbol names.
    remarks = [line for line in text.splitlines()
               if re.search(r"'[^']+12begin_tagged17h[^']+' inlined into '[^']+7records3put17h[^']+'", line)]
    if len(remarks) != 1:
        raise ValueError(f"expected one label inlining, got {len(remarks)}")
    path = out / "decision.log"
    path.write_text(remarks[0] + "\n", encoding="utf-8")
    dest = out / "live"
    q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={path}"])
    return dest


def exercise(folder):
    shutil.copyfile(CORPUS / "cases.tsv", folder / "cases.tsv")
    q.run_tests(folder)


def controls(folder, check, *, single):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    if single:
        (obj, sec), = [pair for name, values in funcs.items() if "diag..PeerConnectionStatus" in name
                       for pair in values if "9serialize17" in name and
                       pair[0].sh[pair[1]][5] == len(check.r.body(check.VALUE))]
        fields = [check.p.symbol(obj.symbol(i)) for _, (rel, i, add) in
                  sorted(obj.relocations(sec).items())
                  if rel == 4 and add == -4 and "15serialize_entry" in obj.symbol(i)]
        _, label = fields
        target, want = check.COUNT, 393
    else:
        (obj, sec), = [pair for name, values in funcs.items() if "4diag7publish17" in name
                       for pair in values]
        label, = [check.p.symbol(obj.symbol(i)) for rel, i, add in obj.relocations(sec).values()
                  if rel == 4 and add == -4 and "records3put" in obj.symbol(i)]
        target, want = check.ROW, 940
    (obj, sec), = funcs[label]
    raw = obj.section(sec)
    print("control", hex(target), "compiler", len(raw), "target", len(check.r.body(target)), check.r.sha(raw))
    check.require(len(raw) == want != len(check.r.body(target)), "control extent")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--runtime", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        out = Path(folder)
        p = q.stream.prepare(out)
        print("Standard Serde with ordinary tuples", flush=True)
        stock = libs(out, p, "stock_")
        src = out / "stock_node"
        flags = ["--cfg", "ordinary"]
        normal = compile_node(p, stock, src, tests=True, flags=flags)
        q.link(src, normal, out / "baseline", flags)
        exercise(out / "baseline")
        print("Borrowed snapshot, checked order and shared status formatter", flush=True)
        specialize(p)
        args0 = libs(out, p, "")
        entry = out / "entry"
        common = compile_node(p, args0, entry, tests=True)
        live = replay(entry, common, out / "tested")
        exercise(live)
        if args.repeat or args.controls:
            node = out / "node"
            options = compile_node(p, args0, node)
            again = replay(node, options, out / "retained")
        if args.controls:
            q.link(node, options, out / "no_replay")
            src = out / "one_consumer"
            only = compile_node(p, args0, src, flags=["--cfg", "single_status"])
            q.link(src, only, out / "one")
            debug = out / "assertions"
            flags = ["-Cdebug-assertions=yes"]
            dev = compile_node(p, args0, debug, tests=True, flags=flags)
            q.link(debug, dev, out / "checked", flags)
            exercise(out / "checked")
        # Use the recorded synthetic input and the runtime driver only for
        # behavioral checks. The compiler never reads the captured executable.
        import runtime
        history = (live / "history.jsonl").read_bytes()
        if history != runtime.history()[2]:
            raise ValueError("different saved output")
        if args.runtime:
            runtime.run(out, history)
        import check_status as check
        for name in ("history.jsonl", "boundary.jsonl"):
            raw = (live / name).read_bytes()
            check.require(raw == (out / "baseline" / name).read_bytes(), "standard output " + name)
            if args.controls:
                check.require(raw == (out / "checked" / name).read_bytes(), "debug output " + name)
            print("identical", name, len(raw), check.r.sha(raw))
        check.edges()
        data, doc = check.inspect(live)
        if args.repeat or args.controls:
            check.require((data, doc) == check.inspect(again), "second compilation differs")
            print("second compilation agrees")
        if args.controls:
            controls(out / "no_replay", check, single=False)
            controls(out / "one", check, single=True)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
