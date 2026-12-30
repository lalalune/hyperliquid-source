"""Compile each borrowed-list report against its own stock controls and trace."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from list_sources import HERE, ROOT, PACKETS, PROGRAM, load


def projected(case, builder, p, libs, dest, *, tests):
    program = load("list_program", PROGRAM / "program.py")
    model = builder.model()
    if case == "commit":
        start = model.index("impl Serialize for Commit<'_> {")
        end = model.index("#[repr(transparent)]", start)
        model = model[:start]+(HERE / "commit.rs").read_text(encoding="utf-8")+"\n"+model[end:]
        return program.compile_record(p, libs, dest, model, builder, tests, HERE / "commit_check.rs")
    if case == "keys":
        sig = "msg: Unknown<'_>) {\n    "
    else:
        sig = "msg: Message<'_>) {\n    "
        model = builder.tools.replace_once(model, "{put, Liner, Writer}", "{Liner, Writer}")
    model = builder.tools.replace_once(model, sig+"put(liner, &now, &(Stamp(now), msg))",
                                        sig+"base::records::put_items(liner, &now, &(Stamp(now), msg.0))")
    return program.compile_record(p, libs, dest, model, builder, tests, HERE / (case+"_check.rs"))


def replay(case, builder, src, args):
    """Keep the original inlining choices, keyed to the explicit list writer."""
    threshold = {"keys": "510", "groups": "18000 -inline-cold-callsite-threshold=560",
                 "commit": "6500"}[case]
    trace = builder.q.link(src, args, src / "pilot", [
        f"-Cllvm-args=-pass-remarks=inline -inline-threshold={threshold}"
    ], capture=True)
    pattern = re.compile(r"'([^']+)' inlined into '([^']+)'")
    chosen = []
    for line in trace.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        callee, caller = match.groups()
        explicit = "7records9put_items17h" in caller
        if case == "commit":
            if builder.choose(callee, caller) or ("14start_sequence" in callee and "diag..Commit$" in caller):
                chosen.append(line)
        elif case == "keys":
            if (explicit or "7records3put17h" in caller) and "12begin_tagged17h" in callee:
                chosen.append(line)
        elif explicit and any(tag in callee for tag in ("group_start17h", "Liner4text17h")):
            chosen.append(line)
    if case == "commit":
        if not any("14start_sequence" in line for line in chosen):
            raise ValueError("tuple start decision")
    elif len(chosen) != (5 if case == "keys" else 2):
        raise ValueError("list inline decisions")
    profile = src / "selected.log"
    profile.write_text("".join(line+"\n" for line in chosen), encoding="utf-8")
    dest = src / "live"
    builder.q.link(src, args, dest, [f"-Cllvm-args=-cgscc-inline-replay={profile}"])
    return dest


def build(out, case, controls, repeat):
    base = PACKETS[case]
    sys.path.insert(0, str(base))
    builder = load("report_builder", base / "build.py")
    if case == "keys":
        import runtime_events as observer
        labels = ("trace", "widths", "lists")
    else:
        import observe as observer
        labels = ("trace", "boundaries")

    data = observer.observe(out)
    oracle = observer.expected(data)
    if data != (base / "observed.tsv").read_bytes():
        raise ValueError("saved observer output changed")
    p = builder.q.stream.prepare(out)
    stock = out / "standard"
    opts = builder.compile_node(p, builder.libs(out, p, "std"), stock, ordinary=True, tests=True)
    builder.q.link(stock, opts, stock / "live")
    normal = builder.exercise(stock / "live", data, oracle)
    builder.specialize(p)
    if controls:
        former = out / "former"
        opts = builder.compile_node(p, builder.libs(out, p, "old"), former, tests=False)
        old = builder.replay(former, opts)
    if case == "commit":
        core = p / "vendor/serde_core-1.0.229/src/ser/mod.rs"
        prior = (base / "trait.rs").read_text(encoding="utf-8")
        extended = prior+"\n"+(HERE / "commit_start.rs").read_text(encoding="utf-8")
        core.write_text(builder.tools.replace_once(core.read_text(encoding="utf-8"), prior, extended), encoding="utf-8")
    else:
        for where, suffix in (("vendor/serde_json-1.0.154/src/tagged.rs", ".rs"),
                              ("base/src/records.rs", "_put.rs")):
            path = p / where
            path.write_text(path.read_text(encoding="utf-8")+"\n"+(HERE / (case+suffix)).read_text(encoding="utf-8"), encoding="utf-8")
    opts = builder.libs(out, p, "projected")
    tested = out / "tests"
    live = replay(case, builder, tested, projected(case, builder, p, opts, tested, tests=True))
    lines = builder.exercise(live, data, oracle)
    if lines != normal:
        raise ValueError("direct list output differs")
    if repeat:
        second = out / "retained"
        linked = replay(case, builder, second, projected(case, builder, p, opts, second, tests=False))
    # No instruction bytes inform compilation or selection of replay edges.
    import verify_lists as check
    packet = check.source(case)
    for label, data in zip(labels, lines, strict=True):
        print("identical output", label, data.count(b"\n"), len(data), packet.r.sha(data))
    proof = check.inspect(packet, case, live, live.parent / "selected.log")
    if repeat:
        packet.require(proof == check.inspect(packet, case, linked, linked.parent / "selected.log"), "retained link")
        print("tested and retained comparisons agree")
    if controls:
        check.earlier(packet, case, old, old.parent / "selected.log")
    return proof


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=PACKETS)
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not (args.repeat and args.controls):
        parser.error("--write requires --repeat and --controls")
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, doc = build(Path(tmp), args.case, args.controls, args.repeat)
    import hashlib
    for suffix, data in ((".bin", body), (".json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / (args.case+suffix)
        if args.write:
            path.write_bytes(data)
        if path.read_bytes() != data:
            raise ValueError("regeneration mismatch " + path.name)
        print(hashlib.sha256(data).hexdigest(), path.name)


if __name__ == "__main__":
    main()
