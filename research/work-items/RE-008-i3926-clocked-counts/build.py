"""Rebuild the #115 report using both empty-list paths and the earlier decimal control."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from program import compile_record

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-008-i3926-mempool-size-record"
spec = importlib.util.spec_from_file_location("size_compiler", PREV / "build.py")
size = importlib.util.module_from_spec(spec)
spec.loader.exec_module(size)
sys.path.insert(0, str(PREV))


def projected(p, libs, dest, *, tests):
    model = size.tools.replace_once(size.model(), "put(liner, &now, &(Stamp(now), msg))",
                                    "base::records::put_sizes(liner, &now, &(Stamp(now), &msg.0))")
    model = size.tools.replace_once(model, "{put, Liner, Writer}", "{Liner, Writer}")
    return compile_record(p, libs, dest, model, size, tests, HERE / "direct.rs")


def replay(src, args):
    """Choose the prefix and line-wrapper edges by symbol in each fresh compiler trace."""
    trace = size.q.link(src, args, src / "pilot", [
        "-Cllvm-args=-pass-remarks=inline -inline-threshold=21900 -inline-cold-callsite-threshold=325 "
        "-import-instr-limit=195"
    ], capture=True)
    pair = re.compile(r"'([^']+)' inlined into '([^']+)'")
    selected = {}
    for line in trace.splitlines():
        hit = pair.search(line)
        if hit and "7records9put_sizes17" in hit[2]:
            for marker in ("10stat_start17", "5Liner4text17"):
                if marker in hit[1]:
                    if marker in selected:
                        raise ValueError("ambiguous inline decision for " + marker)
                    selected[marker] = line
    if len(selected) != 2:
        raise ValueError(f"incomplete statistics prefix decisions {list(selected)}")
    profile = src / "selected.log"
    profile.write_text("".join(line+"\n" for line in selected.values()), encoding="utf-8")
    dest = src / "live"
    size.q.link(src, args, dest, [
        f"-Cllvm-args=-cgscc-inline-replay={profile} -inline-threshold=210 "
        "-locally-hot-callsite-threshold=225 -import-instr-limit=195"
    ])
    return dest


def build(out, controls, repeat):
    import observe

    data = observe.observe(out)
    expected = observe.expected(data)
    if data != (PREV / "observed.tsv").read_bytes():
        raise ValueError("consensus checkpoints changed")
    p = size.q.stream.prepare(out)
    src = out / "ordinary"
    opts = size.compile_node(p, size.libs(out, p, "std"), src, tests=True, ordinary=True)
    size.q.link(src, opts, src / "live")
    ordinary = size.exercise(src / "live", data, expected)
    size.specialize(p)
    header = p / "vendor/serde_json-1.0.154/src/tagged.rs"
    if controls:
        src = out / "former"
        opts = size.compile_node(p, size.libs(out, p, "old"), src, tests=False)
        before = size.replay(src, opts)
        shutil.copyfile(HERE / "counts.rs", header)
        src = out / "reload"
        opts = size.compile_node(p, size.libs(out, p, "control"), src, tests=True)
        reload = size.replay(src, opts)
        if size.exercise(reload, data, expected) != ordinary:
            raise ValueError("reload control output differs")

    header.write_text((HERE / "counts.rs").read_text(encoding="utf-8")+"\n"+(HERE / "frame.rs").read_text(encoding="utf-8"), encoding="utf-8")
    records = p / "base/src/records.rs"
    records.write_text(records.read_text(encoding="utf-8")+"\n"+(HERE / "put.rs").read_text(encoding="utf-8"), encoding="utf-8")
    opts = size.libs(out, p, "cached")
    tested = out / "tests"
    live = replay(tested, projected(p, opts, tested, tests=True))
    lines = size.exercise(live, data, expected)
    if lines != ordinary:
        raise ValueError("stock and projected rows differ")
    if repeat:
        other = out / "retained"
        linked = replay(other, projected(p, opts, other, tests=False))
    # Neither the compilers nor the decision filters use bytes from #115.
    import verify_counts as check

    for name, contents in zip(("trace", "boundaries"), lines, strict=True):
        print("identical output", name, contents.count(b"\n"), len(contents), check.r.sha(contents))
    result = check.inspect(live, live.parent / "selected.log")
    if repeat:
        check.require(result == check.inspect(linked, linked.parent / "selected.log"), "retained link")
        print("tested and retained comparisons agree")
    body, doc = result
    row, = doc["records"]
    if controls:
        _, old, proof = check.prev.inspect(before, before.parent / "selected.log")
        check.require(old == (PREV / "writer.bin").read_bytes(), "historical control")
        check.require(check.r.sha(old) == proof["unequal"]["source_sha256"], "control digest")
        print("earlier object", len(old), check.r.sha(old))
        raw, control = check.inspect(reload, reload.parent / "selected.log", cached=False)
    else:
        raw = (HERE / "reload.bin").read_bytes()
    counts, flow = check.comparison(raw, row["relocations"], row["sites"])
    doc["control"] = dict(source_body_sha256=check.r.sha(raw), comparison=counts, flow=flow)
    if controls:
        # Everything else, including all fields, frames and helper identities,
        # is shared between the two equal-length builds.
        expected_control = dict(doc)
        override = expected_control.pop("control")
        expected_control["records"] = [{**row, **override}]
        check.require(control == expected_control, "reload evidence")
    return body, raw, doc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not (args.repeat and args.controls):
        parser.error("--write requires --repeat and --controls")
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, reload, record = build(Path(tmp), args.controls, args.repeat)
    from verify_counts import r, require
    files = {"writer.bin": body, "reload.bin": reload,
             "records.json": (json.dumps(record, indent=2)+"\n").encode()}
    for name, data in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "regeneration mismatch " + name)
        print(r.sha(data), name)


if __name__ == "__main__":
    main()
