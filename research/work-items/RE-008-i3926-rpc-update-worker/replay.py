"""Build the actual worker checks offline and extract the Tokio helper they call."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import poll

CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2"]
CRATES = ["node115-consensus", "net-utils", "node115-rpc-store-fifo"]


def libraries(root, release):
    env = dict(os.environ, CARGO_PROFILE_RELEASE_PANIC="unwind", CARGO_NET_OFFLINE="true",
               CARGO_PROFILE_RELEASE_LTO="thin", CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    libs = []
    for name in CRATES:
        crate = ROOT / "src" / name
        target = root / name
        mode = ["--release"] if release else []
        features = ["--features", "channels"] if name == "net-utils" else []
        subprocess.run([*CARGO, *mode, *features, "--manifest-path", crate / "Cargo.toml",
                        "--target-dir", target], cwd=ROOT, env=env, check=True)
        path = target / ("release" if release else "debug")
        lib = name.replace("-", "_")
        libs.extend([f"-Ldependency={path}/deps", "--extern", f"{lib}={path}/lib{lib}.rlib"])
        if name == "net-utils":
            for dep in ("chrono", "node115_base"):
                obj, = sorted((path / "deps").glob(f"lib{dep}-*.rlib"))
                libs.extend(["--extern", f"{dep}={obj}"])
    return libs


def compile_and_test(out, libs, units=4, *, separate=False, debug=False):
    out.mkdir()
    for name in ("check.rs", "polls.tsv"):
        shutil.copyfile(HERE / name, out / name)
    args = ["rustc", "+1.95.0", "--edition=2024", "--test", "--error-format=short"]
    if not debug:
        args += ["-Copt-level=3", "-Clto=thin", "-Cllvm-args=-threads=2", "-Csave-temps",
                 "-Coverflow-checks=yes", f"-Ccodegen-units={units}"]
        if separate:
            args.append("-Cllvm-args=-no-stack-coloring")
    subprocess.run([*args, *libs, "check.rs"], cwd=out, check=True)
    subprocess.run([out / "check", "--test-threads=1"], cwd=out, check=True)


def rebuild(debug_too=False, repeat=False):
    node = poll.elf.load_target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        root = Path(tmp)
        if debug_too:
            compile_and_test(root / "debug", libraries(root, False), debug=True)
        libs = libraries(root, True)
        first = root / "first"
        compile_and_test(first, libs)
        body, row = poll.inspect(first, node)
        if repeat:
            second = root / "second"
            compile_and_test(second, libs, 3)
            poll.require((body, row) == poll.inspect(second, node), "second link")
            separate = root / "distinct-stack"
            compile_and_test(separate, libs, separate=True)
            poll.require((body, row) == poll.inspect(separate, node), "distinct stack slots")
            print("Three release links agree on all 501 bytes")
    return body, dict(sha256=poll.digest(node.data), records=[row])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--debug-too", action="store_true")
    parser.add_argument("--repeat", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for script in ("vectors.py", "unwind.py"):
        subprocess.run([sys.executable, "-B", HERE / script], cwd=ROOT, check=True)
    body, doc = rebuild(args.debug_too, args.repeat)
    for name, payload in (("poll.bin", body), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        poll.require(path.read_bytes() == payload, f"compiler drift {name}")
        print(poll.digest(payload), name)


if __name__ == "__main__":
    main()
