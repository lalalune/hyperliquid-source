"""Rebuild source variants of harness/ in a temporary copy and compare each expand_tilde body with node FDE 0x1500c10 (negative results).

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

FILES = ("awsb/src/lib.rs", "Cargo.toml")
BODY = 'path.strip_prefix("~/").map_or_else(|| path.to_string(), |rest| format!("{}/{}", STATIC_CONFIG.home_dir, rest))'
FMT = 'format!("{}/{}", STATIC_CONFIG.home_dir, rest)'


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
    ("match-strip-prefix", sub("awsb/src/lib.rs", BODY, 'match path.strip_prefix("~/") { Some(rest) => %s, None => path.to_string() }' % FMT)),
    ("match-strip-prefix-ref-rest", sub("awsb/src/lib.rs", BODY, 'match path.strip_prefix("~/") { None => path.to_string(), Some(rest) => %s }' % FMT.replace(", rest)", ", &rest)"))),
    ("map-unwrap-or-else", sub("awsb/src/lib.rs", BODY, 'path.strip_prefix("~/").map(|rest| %s).unwrap_or_else(|| path.to_string())' % FMT)),
    ("if-let-early-return", sub("awsb/src/lib.rs", BODY, 'if let Some(rest) = path.strip_prefix("~/") { return %s; } path.to_string()' % FMT)),
    ("starts-with-get-unchecked", sub("awsb/src/lib.rs", BODY, 'if path.starts_with("~/") { format!("{}/{}", STATIC_CONFIG.home_dir, unsafe { path.get_unchecked(2..) }) } else { path.to_string() }')),
    ("codegen-units-16", sub("Cargo.toml", "codegen-units = 256", "codegen-units = 16")),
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
