"""Rebuild the commit and cleanup reports in Linux node #115."""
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
    # Keep the key as an independent inline decision for both pair kinds.
    head = tools.replace_once(head, "impl Serialize for Key {\n    #[inline(always)]\n",
                              "impl Serialize for Key {\n")
    # Compile the common returning formatter in its own module so the
    # block-list loop and the separate formatter have distinct link roots.
    start = head.index("#[inline(never)]\npub fn serialize_raw")
    end = head.index("impl Serialize for Wide")
    raw = "use return_hex::serialize_raw;\nmod return_hex {use super::*;\n" + head[start:end] + "}\n"
    small = query[query.index("// Retain a second"):query.index("pub fn retain()")]
    return "\n".join((head[:start], raw, head[end:], small, (HERE / "reports.rs").read_text(encoding="utf-8")))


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


def choose(helper, owner):
    """Select only caller/callee pairs in the typed serializer chain."""
    if "7records3put17h" in owner:
        return any(x in helper for x in ("diag..Commit$", "diag..Prune$",
                                         "tag_borrowed_series", "tag_owned_series"))
    if "11collect_seq17h" in helper:
        return "diag10block_list17h" in owner or "17serialize_element17h" in owner
    if "17serialize_element17h" in helper:
        return "diag..Commit$" in owner
    return "diag..Key$" in helper and (
        "tag_borrowed_series" in owner or "tag_owned_series" in owner)


def replay(src, args):
    trace = q.link(src, args, src / "pilot", [
        "-Cllvm-args=-pass-remarks=inline -inline-threshold=6500"
    ], capture=True)
    pair = re.compile(r"'([^']+)' inlined into '([^']+)'")
    selected = []
    for line in trace.splitlines():
        hit = pair.search(line)
        if hit and choose(hit[1], hit[2]):
            selected.append(line)
    if not selected:
        raise ValueError("no decisions")
    print("selected", len(selected), "compiler remarks")
    profile = src / "selected.log"
    profile.write_text("".join(line+"\n" for line in selected), encoding="utf-8")
    dest = src / "live"
    q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile}"])
    return dest


def controls(folder, mode, check):
    funcs, _ = check.q.object_row(sorted(folder.glob("hl.node.*.o")))
    for label, row in check.SOURCES.items():
        tag = label + "_at"
        (obj, sec), = [code for key, entries in funcs.items() if f"4diag{len(tag)}{tag}17h" in key
                       for code in entries]
        callee, = [check.p.symbol(obj.symbol(i)) for rel, i, add in obj.relocations(sec).values()
                   if rel == 4 and add == -4 and "records3put" in obj.symbol(i)]
        (owner, index), = funcs[callee]
        body = owner.section(index)
        print("control", mode, label, len(body), check.r.sha(body))
        if row in check.NEW:
            check.require(len(body) != len(check.r.body(row)), "control extent")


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
        import verify_batch as check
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
    files = {"bodies.bin": blob, "long_tuple.bin": miss,
             "records.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for name, content in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(content)
        check.require(path.read_bytes() == content, "compiler drift in " + name)
        print(check.r.sha(content), name)


if __name__ == "__main__":
    main()
