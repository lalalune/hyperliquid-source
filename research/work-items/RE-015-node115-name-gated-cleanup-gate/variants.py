"""Rebuild source variants of harness/ in a temporary copy and compare each cleanup body with node FDE 0x1563fc0 (negative results).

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

CALL_OTHER = "    let _ = std::hint::black_box(store::remove_other(&s, std::hint::black_box(3)));"
RETRY_BODY_START = "    let mut last = None;"
RETRY_BODY_END = "    Err(anyhow::anyhow!("
SIMPLE = "    std::fs::remove_dir(path)?;" + chr(10) + "    Ok(())" + chr(10) + "" + chr(125) + chr(10)


def simple_retry(s: str) -> str:
    a = s.index(RETRY_BODY_START)
    b = s.index(chr(10), s.index(RETRY_BODY_END)) + 1
    b = s.index(chr(10), b) + 1
    return s[:a] + SIMPLE + s[b:]


VARIANTS = [
    ("committed", lambda s, m: (s, m)),
    ("pub-static-other", lambda s, m: (s.replace("static OTHER", "pub static OTHER"), m)),
    ("second-retry-caller-unreached", lambda s, m: (s, m.replace(CALL_OTHER, ""))),
    ("retry-path-not-escaping", lambda s, m: (simple_retry(s), m)),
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
        src = (work / "store/src/lib.rs").read_text(encoding="utf-8")
        main_rs = (work / "app/src/main.rs").read_text(encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / "target"), RUSTFLAGS=v.EMIT_RELOCS)
        for name, f in VARIANTS:
            vs, vm = f(src, main_rs)
            if name != "committed":
                v.require((vs, vm) != (src, main_rs), "variant %s did not change the source" % name)
            (work / "store/src/lib.rs").write_text(vs, encoding="utf-8")
            (work / "app/src/main.rs").write_text(vm, encoding="utf-8")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=work, env=env, check=True)
            e = v.Elf((Path(td) / "target/release/app").read_bytes())
            va, n, _sym = e.symbol(v.SYM)
            ob = ins(e.read(va, n))
            m = sum(q.size for q in difflib.SequenceMatcher(None, ob, nb, autojunk=False).get_matching_blocks())
            print("%-34s size %d/%d instructions-matched %d/%d" % (name, n, len(node), m, len(nb)))


if __name__ == "__main__":
    main()
