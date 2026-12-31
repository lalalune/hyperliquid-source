"""Replay the request book against both compact decimal builds of the sweep."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from program import compile_record

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-008-i3926-request-range-reports"
spec = importlib.util.spec_from_file_location("ranges_compiler", PREV / "build.py")
ranges = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ranges)
sys.path.insert(0, str(PREV))


def projected(p, libs, dest, *, tests):
    model = ranges.tools.replace_once(
        ranges.model(),
        "row: Cleared<'_>) {\n    put(l, &now, &(Stamp(now), row));",
        "row: Cleared<'_>) {\n    base::records::put_pruned(l, &now, &(Stamp(now), row.0));")
    return compile_record(p, libs, dest, model, ranges, tests, HERE / "expiry_check.rs")


def replay(src, args):
    """Observe both inlining passes before reducing the ordinary threshold."""
    trace = ranges.q.link(src, args, src / "pilot", [
        "-Cllvm-args=-pass-remarks=inline -inline-threshold=5300 -inline-cold-callsite-threshold=510"
    ], capture=True)
    selected = [line for line, callee, caller, _ in ranges.remarks(trace)
                if any(n in caller for n in ("7records3put", "7records10put_pruned")) and any(s in callee for s in (
                    "Liner4text", "13request_start", "12prune_prefix", "diag..Reasons$"))]
    if not any("12prune_prefix" in line for line in selected):
        raise ValueError("missing report choices")
    path = src / "initial.log"
    path.write_text("".join(line+"\n" for line in selected))
    ordinary = ranges.q.link(src, args, src / "observed", [
        f"-Cllvm-args=-cgscc-inline-replay={path} -pass-remarks=inline"], capture=True)
    # Keep the formatting and error-handling choices while leaving the
    # library map iterator as a real call at all three sites.
    for line, callee, caller, cost in ranges.remarks(ordinary):
        if cost < 145 or "btree..map..Iter" in callee:
            continue
        if "format_escaped_str17" in callee or (
                "drop_in_place" in callee and "serde_json..error..Error" in callee and
                any(n in caller for n in ("7records3put", "7records10put_pruned"))):
            selected.append(line)
    selected = list(dict.fromkeys(selected))
    print("selected", len(selected), "compiler remarks")
    profile = src / "selected.log"
    profile.write_text("".join(line+"\n" for line in selected))
    dest = src / "live"
    ranges.q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile} -inline-threshold=145"])
    return dest


def build(out, controls, repeat):
    import observe

    data = observe.observe(out)
    expected = observe.expected(data)
    if data != (PREV / "observed.tsv").read_bytes():
        raise ValueError("request book observations changed")
    p = ranges.q.stream.prepare(out)
    src = out / "ordinary"
    opts = ranges.compile_node(p, ranges.libs(out, p, "std"), src, tests=True, ordinary=True)
    ranges.q.link(src, opts, src / "live")
    ordinary = ranges.exercise(src / "live", data, expected)
    ranges.specialize(p)
    if controls:
        src = out / "former"
        opts = ranges.compile_node(p, ranges.libs(out, p, "old"), src, tests=False)
        before = ranges.replay(src, opts)
    header = p / "vendor/serde_json-1.0.154/src/tagged.rs"
    header.write_text(header.read_text()+"\n"+(HERE / "expiry.rs").read_text())
    records = p / "base/src/records.rs"
    records.write_text(records.read_text()+"\n"+(HERE / "expiry_put.rs").read_text())
    opts = ranges.libs(out, p, "cached")
    tested = out / "tests"
    live = replay(tested, projected(p, opts, tested, tests=True))
    lines = ranges.exercise(live, data, expected)
    if lines != ordinary:
        raise ValueError("stock and projected rows differ")
    if repeat:
        other = out / "retained"
        linked = replay(other, projected(p, opts, other, tests=False))
    # Load the target only after all compilations and inlining decisions.
    import verify_pruned as check

    for name, contents in zip(("trace", "boundaries"), lines, strict=True):
        print("identical output", name, contents.count(b"\n"), len(contents), check.r.sha(contents))
    result = check.inspect(live, live.parent / "selected.log")
    if repeat:
        check.require(result == check.inspect(linked, linked.parent / "selected.log"), "retained link")
        print("tested and retained comparisons agree")
    if controls:
        _, old, proof = check.request.inspect(before, before.parent / "selected.log")
        check.require(old == (PREV / "pruned.bin").read_bytes(), "historical control")
        check.require(check.r.sha(old) == proof["unequal"]["source_sha256"], "control digest")
        print("earlier object", len(old), check.r.sha(old))
    return result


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
        body, record = build(Path(tmp), args.controls, args.repeat)
    from verify_pruned import r, require
    files = {"pruned.bin": body,
             "expiry.json": (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()}
    for name, data in files.items():
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "regeneration mismatch " + name)
        print(r.sha(data), name)


if __name__ == "__main__":
    main()
