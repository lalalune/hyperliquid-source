"""Typed writers for the three borrowed RPC records in Linux node #115."""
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
ERRORS = HERE.parent / "RE-001-node115-consensus-error-fields"
spec = importlib.util.spec_from_file_location("paired_build", PAIR / "build.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
q, tools = pair.q, pair.q.tools


def model():
    """Reuse the range encoder and error schema without their extra roots."""
    query = (pair.PREV / "query.rs").read_text(encoding="utf-8")
    error = (ERRORS / "diag.rs").read_text(encoding="utf-8")
    prefix = query[:query.index("#[repr(transparent)]")]
    small = query[query.index("// Retain a second"):query.index("pub fn retain()")]
    # Keep the schema, tagging and variant order. Both widths use the
    # returning formatter in query.rs. The stream key uses the inline one.
    types = error[error.index("use std::net::Ipv4Addr;"):error.index("use base::records::Writer;")]
    types = tools.replace_once(types, "#[derive(Serialize)]\npub struct Round(pub u64);", "")
    types = types.replace("Key<20>", "Short").replace("Key<32>", "Wide")
    return "\n".join((prefix, small, types, (HERE / "report.rs").read_text(encoding="utf-8")))


def specialize(p):
    # All changes here apply to the new build copy under work/.
    pair.specialize(p)
    core = p / "vendor/serde_core-1.0.229/src/ser"
    api = core / "mod.rs"
    api.write_text(tools.replace_once(api.read_text(encoding="utf-8"), (PAIR / "trait.rs").read_text(encoding="utf-8"),
                                      (HERE / "trait.rs").read_text(encoding="utf-8")), encoding="utf-8")
    net = core / "impls.rs"
    text = net.read_text(encoding="utf-8")
    for name in ("SocketAddr", "SocketAddrV4", "SocketAddrV6"):
        mark = "impl Serialize for net::" + name + " {"
        text = tools.replace_once(text, mark, mark + " #[inline(always)]")
    net.write_text(text, encoding="utf-8")
    js = p / "vendor/serde_json-1.0.154/src/ser.rs"
    lines = js.read_text(encoding="utf-8").splitlines(keepends=True)
    for n, mark in ((140, "fn serialize_u64("), (1653, "fn write_u64<")):
        if lines[n].strip() != "#[inline]" or mark not in lines[n+1]:
            raise ValueError("formatter source drift")
        lines[n] = "    #[inline(always)]\n"
    js.write_text("".join(lines), encoding="utf-8")
    shutil.copyfile(HERE / "tagged.rs", js.with_name("tagged.rs"))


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
    args = [*libs, "-Cdebuginfo=line-tables-only", "-Cllvm-args=-threads=1",
            "-Cllvm-args=-dse-memoryssa-walklimit=256"]
    flags = ["--cfg", "ordinary"] if ordinary else []
    subprocess.run([*args, *flags, "--crate-name=node", "--crate-type=rlib", "-Ccodegen-units=12",
                    "-Clinker-plugin-lto", "src/lib.rs"], cwd=dest, check=True)
    return [*args, "--crate-name=hl", "-Clto=thin", "-Csave-temps", "--extern=node=libnode.rlib",
            *(["--test"] if tests else [])]


def replay(src, args):
    # Both retained and test links derive their own decisions from rustc.
    trace = q.link(src, args, src / "pilot", [
        "-Cllvm-args=-pass-remarks=inline -inline-threshold=410 -inline-cold-callsite-threshold=115"
    ], capture=True)
    pattern = re.compile(r"'([^']+)' inlined into '([^']+7records3put17h[^']+)'")
    calls = [(pair[1].split("17h")[0], pair[2], line)
             for line in trace.splitlines() if (pair := pattern.search(line))]
    owners = [name for helper, name, _ in calls if helper.endswith("12begin_tagged")]
    if len(owners) != 2 or len(set(owners)) != 2:
        raise ValueError(f"expected two label calls, got {len(owners)}")
    selected = [line for helper, name, line in calls if name in owners and
                helper.endswith(("12begin_tagged", "4text", "17extend_from_slice"))]
    print("selected", len(selected), "inlinings for", len(owners), "writers")
    profile = src / "decisions.log"
    profile.write_text("\n".join(selected) + "\n", encoding="utf-8")
    dest = src / "live"
    q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile}"])
    return dest


def controls(folder, name, check):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    for tag, *_, row in check.PATHS:
        (obj, sec), = [code for key, entries in funcs.items() if f"4diag{len(tag)}{tag}17h" in key
                       for code in entries]
        callee, = [check.p.symbol(obj.symbol(i)) for rel, i, add in obj.relocations(sec).values()
                   if rel == 4 and add == -4 and "records3put" in obj.symbol(i)]
        (owner, index), = funcs[callee]
        body = owner.section(index)
        print("control", name, tag, len(body), check.r.sha(body))
        if row in check.NEW:
            # The pilot may select other useful inlinings as well. It
            # cannot stand in for the link on which the checks ran.
            check.require(len(body) != len(check.r.body(row)), "control extent")


def exercise(folder, wire, expected):
    (folder / "projection.bin").write_bytes(wire)
    q.run_tests(folder)
    if (folder / "requester.jsonl").read_bytes() != expected:
        raise ValueError("requester line oracle")
    return {name: (folder / name).read_bytes() for name in
            ("ok.jsonl", "err.jsonl", "server.jsonl", "requester.jsonl")}


def main():
    import runtime
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as directory:
        out = Path(directory)
        _, _, oracle = runtime.plan()
        wire = runtime.run(out)
        p = q.stream.prepare(out)
        print("Standard tuples with stock Serde and serde_json", flush=True)
        stock = out / "stock"
        flags = compile_node(p, libs(out, p, "stock"), stock, tests=True, ordinary=True)
        q.link(stock, flags, stock / "live")
        plain = exercise(stock / "live", wire, oracle)
        print("Borrowed reports with typed tuple methods", flush=True)
        specialize(p)
        options = libs(out, p, "typed")
        first = out / "tests"
        flags = compile_node(p, options, first, tests=True)
        live = replay(first, flags)
        typed = exercise(live, wire, oracle)
        if typed != plain:
            raise ValueError("stock and typed outputs differ")
        if args.repeat:
            second = out / "program"
            other = compile_node(p, options, second, tests=False)
            repeated = replay(second, other)
        if args.controls:
            q.link(first, flags, first / "default")
        # Neither the compiler nor the profiling pass consumes target bytes.
        import check_rpc as check
        for name, rows in typed.items():
            print("identical output", name, rows.count(b"\n"), len(rows), check.r.sha(rows))
        check.origins()
        data, doc = check.inspect(live)
        if args.repeat:
            check.require((data, doc) == check.inspect(repeated), "second compilation")
            print("retained and tested links agree")
        if args.controls:
            controls(first / "default", "default", check)
            controls(first / "pilot", "pilot", check)
    for name, content in (("bodies.bin", data), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
