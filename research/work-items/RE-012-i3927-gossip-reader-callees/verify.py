# SPDX-License-Identifier: MIT
"""Run from repository root in an offline namespace. Never execute either probe."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from build import HERE, PACKETS, ROOT, build, load

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw  # noqa: E402
from report import tables  # noqa: E402
from links import need  # noqa: E402


def manifest():
    names = {"README.md", "build.py", "cases.rs", "error.rs", "links.py", "report.py",
             "direct.tsv", "nested.tsv", "gcc16-direct.tsv", "gcc16-nested.tsv",
             "gcc16.log", "verify.py", "offline.log", "replay.sh"}
    rows = (HERE / "MANIFEST.sha256").read_text().splitlines()
    hashes = {name: digest for digest, name in (line.split("  ") for line in rows)}
    need(len(rows) == len(names) and hashes.keys() == names, "manifest membership")
    for name in names:
        need(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == hashes[name], name)


def rust_tests(out):
    args = ["rustc", "+1.95.0", "--edition=2024", "--test"]
    exe = out / "messages"
    subprocess.run([*args, HERE / "cases.rs", "-o", exe], check=True)
    subprocess.run([exe, "--test-threads=1"], check=True)
    (out / "cases.rs").write_bytes((HERE / "cases.rs").read_bytes())
    src = (HERE / "error.rs").read_text()
    for old, new in ((" <= ", " <  "), ("a, b)", "b, a)")):
        wrong = src.replace(old, new, 1)
        need(wrong != src, "no mutation")
        (out / "error.rs").write_text(wrong)
        subprocess.run([*args, out / "cases.rs", "-o", exe], check=True)
        test = subprocess.run([exe, "all_seven_messages", "--exact"], capture_output=True)
        need(test.returncode == 101 and b"assertion" in test.stdout + test.stderr,
             "expected error text mismatch")
    print("two wrong Rust formatters rejected")


def probes(out):
    for name in PACKETS:
        v = load(name)
        yield v, [build(v, out / label / name, model) for label, model
                  in (("original", False), ("model", True))]


def check_tables(direct, nested):
    # Compare whole pairs. No per-cell tolerance, or mixing link layouts.
    for prefix in ("", "gcc16-"):
        if all(data == (HERE / (prefix + name)).read_bytes()
               for name, data in (("direct.tsv", direct), ("nested.tsv", nested))):
            return
    raise ValueError("unrecognized pair of linked comparison tables")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory outside the source tree")
    args = parser.parse_args()
    need(not sys.flags.optimize, "run without -O")
    need(ROOT == Path("/tmp/node115") and args.output == Path("/tmp/proof"),
         "use bash replay.sh to reproduce the linked layout")
    need(os.getenv("CARGO_NET_OFFLINE") == "true", "set CARGO_NET_OFFLINE=true")
    manifest()
    out = args.output.resolve()
    out.mkdir(parents=True)
    v = load(PACKETS[0])
    target = uw.load_target()
    native = v.Elf(v.TARGET)
    need(hashlib.sha256(native.b).hexdigest() == uw.SHA256 == v.TARGET_SHA256, "node #115")
    rust_tests(out)
    direct, nested = tables(probes(out), target, native)
    for name, data in (("direct.tsv", direct), ("nested.tsv", nested)):
        (out / name).write_bytes(data)
        print(name, hashlib.sha256(data).hexdigest())
    check_tables(direct, nested)


if __name__ == "__main__":
    main()
