# SPDX-License-Identifier: MIT
"""Retain the failed object comparison so another build can improve it."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-008-node115-traced-link-send" / "harness"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u


def build(constructor=False):
    (ROOT / "work").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="frame-", dir=ROOT / "work"))
    out = work / "harness"
    for file in SOURCE.rglob("*"):
        rel = file.relative_to(SOURCE)
        if file.is_file() and "target" not in rel.parts and (
                file.name in ("Cargo.toml", "Cargo.lock") or file.suffix == ".rs"):
            (out / rel.parent).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, out / rel)
    (work / "src").symlink_to(ROOT / "src", target_is_directory=True)
    with (out / "Cargo.toml").open("a") as f:
        f.write('\n[patch.crates-io]\ntokio = { path = "../src/net-utils/vendor/tokio-1.53.1" }\n'
                'pin-project-lite = { path = "../src/net-utils/vendor/pin-project-lite-0.2.19" }\n')
    net = out / "net/src"

    def replace(file, old, new):
        data = file.read_text(encoding="utf-8")
        if data.count(old) != 1:
            raise ValueError(f"expected one {old!r} in {file.name}")
        file.write_text(data.replace(old, new), encoding="utf-8")

    replace(net / "lib.rs", "pub fn keep() {", "pub fn keep() {\n    black_box(table::broadcast as fn(_, _));")
    replace(net / "lib.rs", "    black_box(table::send_permit as fn(_, _));\n", "")
    replace(net / "link.rs", "pub struct Timed", "#[derive(Clone)]\npub struct Timed")
    source = (HERE / "fanout.rs").read_text(encoding="utf-8")
    function = source.split("pub mod table {", 1)[1].split("\n}", 1)[0]
    helper, broadcast = function.split("    #[inline(never)]")
    helper = helper[helper.index("    #[inline(always)]"):]
    broadcast = "    #[inline(never)]" + broadcast
    if constructor:
        function = helper + broadcast
    else:
        # Recreate the original unsuccessful build from the same initializer.
        literal = helper.split("-> Timed {", 1)[1].rsplit("}", 1)[0].strip()
        function = broadcast.replace("let message = timed(frame);", "let message = " + literal + ";")
    with (net / "table.rs").open("a") as f:
        f.write("\n" + textwrap.dedent(function) + "\n")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_NET_OFFLINE="true",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="4", RUSTFLAGS="-Csymbol-mangling-version=v0")

    def cargo(*args):
        subprocess.run(["cargo", "+1.95.0", *args], env=env, cwd=out, check=True)

    cargo("generate-lockfile", "--offline")
    cargo("rustc", "--release", "--message-format", "short", "--locked", "--offline",
          "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(work / "build"),
          "-p", "app", "--", "-Csave-temps", "-Csymbol-mangling-version=v0",
          "-Clinker=true", "-Cllvm-args=-inline-threshold=150")
    return work / "build/x86_64-unknown-linux-gnu/release/deps"


def compare(folder):
    found = []
    for path in folder.glob("app-*.net.*.rcgu.o"):
        obj = u.Object(path.read_bytes())
        for names, section, pos, size in obj.functions():
            if any(n.endswith("3net5table9broadcast") for n in names):
                body, fields = obj.body(section, pos, size)
                found.append((body, fields, obj.frame(section, pos)))
    (body, fields, frame), = found
    target = u.load_target()
    address = 0x57E7B00
    want = target.frame(address)
    dst = target.body(address, want["range"])
    raw = [i for i, (a, b) in enumerate(zip(body, dst)) if a != b]
    fixed = [i for i in raw if not any(at <= i < at + width for at, width in fields)]
    print("object", len(body), hashlib.sha256(body).hexdigest())
    print("target", len(dst), hashlib.sha256(dst).hexdigest())
    print("object relocation offsets and widths", sorted(fields))
    print("unwind", u.cause(frame, want))
    print("common span", min(len(body), len(dst)), "missing", max(0, len(dst) - len(body)),
          "extra", max(0, len(body) - len(dst)))
    print("raw differences", len(raw), "outside fields", len(fixed))
    print("unmasked difference offsets", " ".join(hex(i) for i in fixed))


if __name__ == "__main__":
    compare(build())
