"""Recompile the production (non-test) variants of the #115 report probes offline."""
import csv
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def load(folder, filename="build.py"):
    spec = importlib.util.spec_from_file_location("report_variant", folder / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def projected(out, folder, build, variant, dest):
    # Use the same trait extensions and inlining decisions as the retained
    # applications in clocked-counts and transaction-lists.
    counting = folder.name.endswith("clocked-counts")
    if counting:
        model = build.ranges if variant == "expiry" else build.size
    else:
        parent = build.PACKETS[variant]
        model = load(parent)
    src = model.q.stream.prepare(out)
    model.specialize(src)
    header = src / "vendor/serde_json-1.0.154/src/tagged.rs"
    records = src / "base/src/records.rs"
    if variant == "commit":
        core = src / "vendor/serde_core-1.0.229/src/ser/mod.rs"
        old = (parent / "trait.rs").read_text(encoding="utf-8")
        extended = old + "\n" + (folder / "commit_start.rs").read_text(encoding="utf-8")
        core.write_text(model.tools.replace_once(core.read_text(encoding="utf-8"), old, extended), encoding="utf-8")
    else:
        if variant == "counts":
            header.write_text((folder / "counts.rs").read_text(encoding="utf-8") + "\n" + (folder / "frame.rs").read_text(encoding="utf-8"), encoding="utf-8")
            suffix = "put.rs"
        else:
            header.write_text(header.read_text(encoding="utf-8") + "\n" + (folder / (variant + ".rs")).read_text(encoding="utf-8"), encoding="utf-8")
            suffix = variant + "_put.rs"
        records.write_text(records.read_text(encoding="utf-8") + "\n" + (folder / suffix).read_text(encoding="utf-8"), encoding="utf-8")
    if counting:
        flags = build.projected(src, model.libs(out, src, "cached"), dest, tests=False)
        return build.replay(dest, flags)
    flags = build.projected(variant, model, src, model.libs(out, src, "projected"), dest, tests=False)
    return build.replay(variant, model, dest, flags)


def compile_report(job, out):
    name, _, variant = job.partition("/")
    folder = HERE.parent / name
    sys.path.insert(0, str(folder))
    b = load(folder, "expiry.py" if variant == "expiry" else "build.py")
    dest = out / "node"
    if variant:
        return projected(out, folder, b, variant, dest)
    if name.endswith("rpc-statistics-writer"):
        src = b.prepare(out)
        b.link(src, b.deps(out, src), dest)
        return dest
    if name.endswith("incoming-stream-writer"):
        src = b.prepare(out)
        b.specialize(src)
        deps = b.tools.deps(out, src)
        b.link(src, deps, b.hex_library(deps, out / "hex"), dest)
        return dest
    q = b if name.endswith("query-writers") else b.q
    src = q.stream.prepare(out)
    if name.endswith("account-state-reports"):
        b.integer_calls(src)
        b.specialize(src)
        batch = load(folder, "batch.py")
        batch.write_source(src, "base/src/records.rs", (folder / "sink.rs").read_text(encoding="utf-8"))
        batch.write_source(src, "vendor/serde_json-1.0.154/src/account_entry.rs", (folder / "account.rs").read_text(encoding="utf-8"))
        return batch.build_link(b.libraries(out, src, "batch"), src, dest, [])
    base = b.previous if name.endswith("flag-writers") else b
    base.specialize(src)
    if name.endswith("flag-writers"):
        flags = b.compile_node(src, base.libraries(out, src, ""), dest, tests=False)
        return base.optimized(dest, flags, out / "result")
    if name.endswith(("paired-report-writers", "query-writers")):
        deps = q.tools.deps(out, src)
        args = q.base_args(src, deps, q.stream.hex_library(deps, out / "hex"), out / "base")
        flags = b.compile_node(src, args, dest)
        return q.optimized(dest, flags, out / "result", tests=False)
    if name.endswith("child-peer-status-line"):
        flags = b.compile_node(src, b.libs(out, src, ""), dest)
        return b.replay(dest, flags, out / "retained")
    if name.endswith("rpc-timeout-record"):
        args = q.base_args(src, b.tools.deps(out, src), [], out / "base")
        return b.compile_model(src, args, dest, tests=False)
    if name.endswith("latency-writer"):
        b.build(src, b.libraries(out, src, ""), dest, tests=False)
        return dest
    args = b.libs(out, src, "typed")
    if name.endswith("admission-address-reports"):
        b.build(src, args, dest, tests=False)
        return dest
    return b.replay(dest, b.compile_node(src, args, dest, tests=False))


def main():
    output = Path(sys.argv[1]).resolve()
    with (HERE / "plan.tsv").open() as src:
        jobs = sorted({r["build"] for r in csv.DictReader(src, delimiter="\t")})
    if len(sys.argv) == 2:
        output.mkdir(parents=True)
        for job in jobs:
            subprocess.run([sys.executable, "-B", __file__, output, job], check=True)
        subprocess.run([sys.executable, "-B", HERE / "replay.py", output], check=True)
        return
    job = sys.argv[2]
    if job not in jobs:
        raise ValueError(job)
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        folder = compile_report(job, Path(scratch))
        dest = output / job
        dest.mkdir(parents=True)
        objects = sorted(folder.glob("hl.node.*.rcgu.o"))
        if not objects:
            raise ValueError("no ThinLTO node objects")
        for obj in objects:
            shutil.copyfile(obj, dest / obj.name)
        print(job, len(objects), "objects", flush=True)


if __name__ == "__main__":
    main()
