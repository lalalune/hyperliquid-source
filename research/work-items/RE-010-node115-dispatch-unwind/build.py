"""Compile the existing action-dispatch sources and yield every object they emit.

Each packet's own verifier does the compiling. Only its temporary directories are kept.
No packet file is written.
"""
import contextlib
import importlib.util
import io
import itertools
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ITEMS = Path(__file__).resolve().parent.parent
ROOT = ITEMS.parent.parent
PREFIX = "RE-010-node115-"
HARNESS = ITEMS / (PREFIX + "action-dispatch-logic-byte-matches") / "harness/Cargo.toml"
PROBED = ("system-send-asset-wrapper send-asset-wrappers validator-status twap-cancel-wrapper "
          "sub-account-modify signer-wrapper reference-wrapper modify-wrapper link-staking-wrapper "
          "governance-vote-wrapper dispatch-admission cwithdraw-wrapper").split()
REBUILT = ("fallible-handlers signer-and-transfer-handlers user-abstraction wrapped-action-caller "
           "system-bole-layout stream-action-caller spot-send-admission override-layout "
           "hip3-admission end-block-caller admission-user-class admission-freeze").split()
PLAIN = ("key-selector-body", "classifier-body")


def load(name):
    path = ITEMS / (PREFIX + name) / "verify.py"
    spec = importlib.util.spec_from_file_location("unwind_" + name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@contextlib.contextmanager
def kept(root):
    """Redirect TemporaryDirectory into root and leave its contents in place."""
    original, count = tempfile.TemporaryDirectory, itertools.count()
    root.mkdir()

    class Keep:
        def __init__(self, *args, **kwargs):
            path = root / str(next(count))
            path.mkdir()
            self.name = str(path)

        def __enter__(self):
            return self.name

        def __exit__(self, *args):
            return False

        def cleanup(self):
            pass

    tempfile.TemporaryDirectory = Keep
    try:
        yield
    finally:
        tempfile.TemporaryDirectory = original


def verifier(name, arguments):
    """Run a packet verifier. Build paths change .llvm suffixes, so its final record check may fail."""
    path = ITEMS / (PREFIX + name) / "verify.py"
    saved = sys.argv, sys.path[:]
    sys.argv, sys.path = [str(path), *arguments], [str(path.parent), *sys.path]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            runpy.run_path(str(path), run_name="__main__")
    except ValueError as error:
        if not re.fullmatch(r"(drift )?records\.json( drift| differs)?", str(error)):
            raise
    finally:
        sys.argv, sys.path = saved


def routers(out):
    """router-mode-guard sources with the subtraction helper from dispatch-switches/unwind."""
    guard = load("router-mode-guard")
    out.mkdir()
    for file in ("slots.rs", "cases.rs"):
        (out / file).write_bytes((guard.BASE / file).read_bytes())
    roots = (guard.BASE / "roots.rs").read_text(encoding="utf-8")
    start = roots.index("#[inline(never)]\nfn elapsed(")
    end = roots.index("impl<const T: bool> Timing", start)
    helper = (ITEMS / (PREFIX + "dispatch-switches") / "unwind/elapsed.rs").read_text(encoding="utf-8")
    (out / "roots.rs").write_text(roots[:start] + helper + roots[end:], encoding="utf-8")
    (out / "dispatch_aligned.rs").write_text(guard.source(), encoding="utf-8")
    rust = ["rustc", "+1.95.0", *guard.d.FLAGS]
    subprocess.run([*rust, "--crate-type=rlib", "slots.rs", "-o", "libslots.rlib"], cwd=out, check=True)
    subprocess.run([*rust, "--extern", "slots=libslots.rlib", "roots.rs", "--crate-type=bin",
                    "--emit=obj", "-o", "roots.o"], cwd=out, check=True)


def exits(deps):
    """The three wrappers whose text matches under the shared-handler-exits options."""
    mod = load("shared-handler-exits")
    for owner in (mod.batch, mod.asset, mod.evm):
        flags = owner.FLAGS
        try:
            owner.FLAGS = flags + mod.options(owner)
            owner.compile_handlers(deps)
        finally:
            owner.FLAGS = flags


def objects():
    sys.dont_write_bytecode = True
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        probes = [tmp / "probe-1", tmp / "probe-2"]
        for probe in probes:
            subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked", "--release",
                            "--manifest-path", str(HARNESS), "-p", "ad_val_ref", "--", "-Csave-temps"],
                           env=dict(os.environ, CARGO_TARGET_DIR=str(probe)), check=True)
        deps = probes[0] / "release/deps"
        jobs = [("routers", lambda: routers(tmp / "routers/source")),
                ("shared-handler-exits", lambda: exits(deps)),
                ("text-handlers", lambda: load("text-handlers").compile_roots(probes[0]))]
        jobs += [(n, lambda n=n: verifier(n, ["--probe", *map(str, probes)])) for n in PROBED]
        jobs += [(n, lambda n=n: verifier(n, ["--rebuild"])) for n in REBUILT]
        jobs += [(n, lambda n=n: verifier(n, [])) for n in PLAIN]
        for name, job in jobs:
            with kept(tmp / name):
                job()
            for path in sorted((tmp / name).rglob("*.o")):
                yield name, path.read_bytes()
