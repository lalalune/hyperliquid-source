"""Build the request and timeout reports offline. Only the Rust test binary executes."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
STREAM = HERE.parent / "RE-008-i3926-incoming-stream-writer"
SPEC = importlib.util.spec_from_file_location("stream_build", STREAM / "build.py")
stream = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stream)
tools = stream.tools


def specialize(p):
    """Extend both temporary traits while preserving serde_json Location lines."""
    core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
    key = "    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error>;"
    core.write_text(tools.replace_once(core.read_text(encoding="utf-8"), key, key + "\n" + (HERE / "trait.rs").read_text(encoding="utf-8")), encoding="utf-8")
    js = p / "vendor/serde_json-1.0.154/src/ser.rs"
    lines = js.read_text(encoding="utf-8").splitlines(keepends=True)
    if lines[61].strip() or lines[309].strip() or "self.serialize_seq(Some(len))" not in lines[307]:
        raise ValueError("unexpected serde_json source")
    lines[61] = 'include!("tagged.rs");\n'
    lines[309] = "    tagged_method!();\n"
    lines[409] = tools.replace_once(lines[409], "fn collect_str<T>", "#[inline(never)] fn collect_str<T>")
    js.write_text("".join(lines), encoding="utf-8")
    shutil.copyfile(HERE / "tagged.rs", js.with_name("tagged.rs"))


def base_args(p, deps, extra, dest):
    """Expose both complete 142-byte reserve specializations in the link."""
    dest.mkdir()
    itoa, = deps.glob("libitoa-*.rlib")
    args = tools.rustc(deps)
    args[args.index("-Crelocation-model=pie")] = "-Crelocation-model=pic"
    args[next(i for i, s in enumerate(args) if s.startswith("base="))] = f"itoa={itoa}"
    subprocess.run([*args, "--crate-name=base", "--crate-type=rlib", "-Clinker-plugin-lto",
                    "-Ccodegen-units=16", "--out-dir", dest, "base/src/lib.rs"], cwd=p, check=True)
    node = tools.rustc(deps) + extra
    node[next(i for i, s in enumerate(node) if s.startswith("base="))] = f"base={dest}/libbase.rlib"
    return [*node, f"-Ldependency={dest}", "--extern", f"itoa={itoa}"]


def compile_node(p, libs, dest, ordinary=False):
    dest.mkdir()
    source = dest / "src"
    shutil.copytree(p / "node/src", source)
    lib = source / "lib.rs"
    lib.write_text(lib.read_text(encoding="utf-8") + "\npub mod diag;\n", encoding="utf-8")
    shutil.copyfile(HERE / "query.rs", source / "diag.rs")
    main = (p / "hl/src/main.rs").read_text(encoding="utf-8")
    (dest / "main.rs").write_text(tools.replace_once(
        main, "fn main() {", "fn main() {\n    node::diag::retain();"), encoding="utf-8")
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1"]
    opts = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*args, *opts, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=8",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    return [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib"]


def one_cpu():
    # Limit only the remark-producing subprocess to one CPU from the current
    # affinity set.
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})


def one_worker(command, cwd):
    """Run a remark-producing link with one LTO worker.

    Rustc can run multiple LTO workers even with LLVM threads=1. A hosted run
    once found one of the two expected remarks; interleaved writes from two
    workers are the suspected cause, not a confirmed one. An empty jobserver
    pipe leaves rustc only its implicit job, so a single worker writes at a time.
    """
    r, w = os.pipe()
    try:
        env = dict(os.environ, CARGO_MAKEFLAGS=f"-j --jobserver-auth={r},{w}")
        return subprocess.run(command, cwd=cwd, text=True, stderr=subprocess.PIPE, env=env,
                              pass_fds=(r, w), preexec_fn=one_cpu)
    finally:
        os.close(r)
        os.close(w)


def link(src, args, dest, flags=(), tests=False, capture=False):
    dest.mkdir()
    job = ["--test", HERE / "check.rs"] if tests else ["main.rs"]
    command = [*args, *flags, "--out-dir", dest, *job]
    result = one_worker(command, src) if capture else subprocess.run(command, cwd=src, text=True)
    if result.returncode and capture:
        print(result.stderr[-2000:])
    result.check_returncode()
    return result.stderr


def decisions(src, args, dest, tests):
    """Record two compiler decisions before loading any target image."""
    flags = ["-Cllvm-args=-pass-remarks=inline -inline-threshold=410"]
    text = link(src, args, dest, flags, tests, capture=True)
    # Keep full lines from the compiler. The call-site chain names both
    # ends. Every other decision stays with the ordinary ThinLTO advisor.
    calls = [line for line in text.splitlines()
             if re.fullmatch(r"remark: [^']+: '[^']+12begin_tagged17h[^']+' inlined into "
                             r"'[^']+7records3put17h[^']+' with \(cost=[^)]*\) at callsite [^;]+;", line)]
    if len(calls) != 2 or len({line.split(" inlined into '")[1].split("'")[0] for line in calls}) != 2:
        # Show what the compiler wrote, so a miss can be told from a torn line.
        print("\n".join(line for line in text.splitlines() if "begin_tagged" in line)[-4000:])
        raise ValueError(f"expected two distinct header inlinings, got {len(calls)}")
    path = dest / "decisions.log"
    path.write_text("\n".join(calls) + "\n", encoding="utf-8")
    print("selected compiler decisions", len(calls))
    return path


def optimized(src, args, out, *, tests):
    out.mkdir()
    path = decisions(src, args, out / "pilot", tests)
    dest = out / "replay"
    link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={path}"], tests)
    if tests:
        run_tests(dest)
    return dest


def run_tests(folder):
    subprocess.run([folder / "hl", "--test-threads=1", "--nocapture"], cwd=folder, check=True)


def controls(folder, name, check):
    """Identify both control rows from clocked caller relocations."""
    funcs, _ = check.object_row(sorted(folder.glob("hl.node.*.o")))
    sizes = []
    for tag in ("request", "timeout"):
        (caller, section), = [v for n, vs in funcs.items() if f"4diag7{tag}17h" in n for v in vs]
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
    check.require(sizes == {"pilot": [1573, 1971], "default": [993, 981]}[name], "control extent")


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
        p = stream.prepare(out)
        print("Ordinary tuples with standard Serde and serde_json", flush=True)
        deps = tools.deps(out, p)
        first = base_args(p, deps, stream.hex_library(deps, out / "stock_hex"), out / "stock_base")
        stock = out / "stock"
        stock_args = compile_node(p, first, stock, ordinary=True)
        link(stock, stock_args, stock / "test", tests=True)
        run_tests(stock / "test")
        print("Tagged tuples", flush=True)
        specialize(p)
        deps = tools.deps(out, p)
        libs = base_args(p, deps, stream.hex_library(deps, out / "hex"), out / "base")
        source = out / "node"
        common = compile_node(p, libs, source)
        live = optimized(source, common, out / "test", tests=True)
        rows = (live / "observed.jsonl").read_bytes()
        if rows != (stock / "test/observed.jsonl").read_bytes():
            raise ValueError("standard and tagged outputs differ")
        if args.repeat:
            source2 = out / "second"
            other = compile_node(p, libs, source2)
            repeated = optimized(source2, other, out / "again", tests=False)
        if args.controls:
            link(source, common, out / "default")
        # The builds and both compiler-generated inlining plans precede
        # inspection of the node. They take no target bytes or addresses.
        import verify as check
        print("identical output", len(rows), check.r.sha(rows))
        check.callers()
        data, doc = check.inspect(live, out / "test/pilot/decisions.log")
        if args.repeat:
            check.require((data, doc) == check.inspect(repeated, out / "again/pilot/decisions.log"),
                          "retained link differs from test link")
            print("second compilation agrees")
        if args.controls:
            controls(out / "default", "default", check)
            controls(out / "test/pilot", "pilot", check)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
