"""Reproduce retained post-LTO objects in an empty directory under ignored work/."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from polls import HERE, VARIANTS, check

ROOT = Path.cwd()
SOURCE = ROOT / "research/work-items/RE-012-node115-rpc-frame-read-poll-partial"
WRITER = ROOT / "research/work-items/RE-012-node115-tcp-write-polls"
RS = Path("net-utils/src/tcp/asynchronous.rs")


def stage(probe):
    for directory in ("net-utils", "critical", "src"):
        shutil.copytree(SOURCE / directory, probe / directory, ignore=shutil.ignore_patterns("target"))
    for file in ("Cargo.toml", "net-utils/Cargo.toml"):
        text = (SOURCE / file).read_text(encoding="utf-8").replace("../../../../src/", str(ROOT / "src") + "/")
        if file == "Cargo.toml":
            text += f'\n[patch.crates-io]\ntikv-jemalloc-sys = {{ path = "{WRITER / "sys"}" }}\n'
        (probe / file).write_text(text, encoding="utf-8")
    # Match the write packet's cfg(prefixed) Rust-only sys crate. Retain the
    # original lock except for its C build and the registry identity of sys.
    parts = (SOURCE / "Cargo.lock").read_text(encoding="utf-8").split("[[package]]")
    rows = []
    for part in parts:
        if part.startswith(('\nname = "cc"\n', '\nname = "find-msvc-tools"\n', '\nname = "shlex"\n')):
            continue
        if part.startswith('\nname = "tikv-jemalloc-sys"\n'):
            part = "".join(line for line in part.splitlines(keepends=True)
                           if not line.startswith(("source = ", "checksum = ", ' "cc",')))
        rows.append(part)
    lock = "[[package]]".join(rows).encode()
    check(hashlib.sha256(lock).hexdigest() == "50abe904113f1e9394e4a55b71c81fd75906a47ae7a4352fa6779ed4a77eab50",
          "unexpected cross-build lock")
    (probe / "Cargo.lock").write_bytes(lock)


def change(probe, variant):
    if variant == "ht":
        subprocess.run(["patch", "-p1", "-i", str(HERE / "callers.patch")], cwd=probe, check=True)
    if variant == "hti":
        code = (probe / RS).read_text(encoding="utf-8")
        marker = "    pub async fn read_exact("
        check(code.count(marker) == 1, "reader signature changed")
        (probe / RS).write_text(code.replace(marker, "    #[inline(always)]\n" + marker), encoding="utf-8")


def rebuild(scratch):
    target = scratch / "target"
    probe = scratch / "probe"
    stage(probe)
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="1",
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(WRITER / "link.sh"),
               CARGO_TARGET_DIR=str(target))
    for variant in VARIANTS:
        change(probe, variant)
        subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", str(probe / "Cargo.toml"),
                        "--release", "--offline", "--locked", "--target", "x86_64-unknown-linux-gnu"],
                       check=True, env=env)
        obj, = target.glob("x86_64-unknown-linux-gnu/release/deps/frames-*.objs/*net_utils*.o")
        shutil.copyfile(obj, scratch / (variant + ".o"))
    subprocess.run([sys.executable, "-B", str(HERE / "polls.py"), str(scratch)], check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="i3911-probe-", dir=ROOT / "work") as tmp:
        rebuild(Path(tmp))
