"""Rebuild source variants of harness/ in a temporary copy and compare each binary_path body with node FDE 0x1564870 (negative results).

Static analysis only. Usage: variants.py  (needs cargo +1.95.0 and the vendored registry; prints one line per variant)
"""
from __future__ import annotations

import difflib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as v

FILES = ("base/src/lib.rs", "awsb/src/lib.rs", "app/src/main.rs", "Cargo.toml")
AWS_CALL = "awsb::aws_build_path(format!(\"{}/{}\", build.build_dir(), name).as_str())"
AWS_INLINE = "format!(\"{}/aws_build/{}\", STATIC_CONFIG.cham_dir, format!(\"{}/{}\", build.build_dir(), name).as_str())"


def sub(path: str, old: str, new: str):
    def f(files: dict) -> dict:
        v.require(old in files[path], "variant pattern missing in %s: %s" % (path, old))
        out = dict(files)
        out[path] = files[path].replace(old, new)
        return out
    return f


def chain(*fs):
    def f(files: dict) -> dict:
        for g in fs:
            files = g(files)
        return files
    return f


VARIANTS = [
    ("committed", lambda f: f),
    ("payload-free-debug", chain(
        sub("base/src/lib.rs", "Debug(Profile), Release", "Debug, Release"),
        sub("base/src/lib.rs", "BuildType::Debug(_) =>", "BuildType::Debug =>"),
        sub("app/src/main.rs", "base::BuildType::Debug(base::Profile::Live)", "base::BuildType::Debug"))),
    ("codegen-units-16", sub("Cargo.toml", "codegen-units = 256", "codegen-units = 16")),
    ("non-generic-str-helper", sub("awsb/src/lib.rs", "aws_build_path<S: std::fmt::Display>(sub: S)", "aws_build_path(sub: &str)")),
    ("aws-arm-in-base-crate", sub("base/src/lib.rs", AWS_CALL, AWS_INLINE)),
]


def ins(b: bytes) -> list:
    return [("%s %s" % (x.mnemonic, x.op_str)) if "rip" not in x.op_str and x.mnemonic[0] not in "jc" else x.mnemonic for x in v.MD.disasm(b, 0)]


def main() -> None:
    data = (v.ROOT / v.TARGET_REL).read_bytes()
    node = v.Elf(data).read(v.FN_VA, v.FN_END - v.FN_VA)
    nb = ins(node)
    with tempfile.TemporaryDirectory(dir=HERE.parent, prefix=".re015-variants-") as td:
        work = Path(td) / "harness"
        shutil.copytree(HERE / "harness", work)
        files = dict((p, (work / p).read_text()) for p in FILES)
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / "target"), RUSTFLAGS=v.EMIT_RELOCS)
        for name, f in VARIANTS:
            vf = f(files)
            if name != "committed":
                v.require(vf != files, "variant %s did not change the source" % name)
            for p, s in vf.items():
                (work / p).write_text(s)
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=work, env=env, check=True)
            e = v.Elf((Path(td) / "target/release/app").read_bytes())
            va, n, _sym = e.symbol(v.SYM)
            ob = ins(e.read(va, n))
            m = sum(q.size for q in difflib.SequenceMatcher(None, ob, nb, autojunk=False).get_matching_blocks())
            print("%-34s size %d/%d instructions-matched %d/%d" % (name, n, len(node), m, len(nb)))


if __name__ == "__main__":
    main()
