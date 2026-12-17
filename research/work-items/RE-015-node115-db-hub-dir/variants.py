"""Rebuild source variants of harness/ in a temporary copy and compare each new_hub body with node FDE 0x57c4420 (negative results).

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

COLLECT = "[DbKind::A, DbKind::B].into_iter().map(|k| (k, open_db(&dir, k))).collect()"

WRAP = chr(35) + "[inline(never)]" + chr(10) + "fn collect_map<I: Iterator<Item = (DbKind, Arc<Db>)>>(i: I) -> BTreeMap<DbKind, Arc<Db>> " + chr(123) + " i.collect() " + chr(125) + chr(10)


def same_crate(src: str, gc: str) -> str:
    body = "".join(l + chr(10) for l in gc.splitlines() if not l.startswith((chr(35) + "!", "//!")))
    return src.replace("use gc::STATIC_CONFIG;", body)


VARIANTS = [
    ("committed", lambda s, g: s),
    ("inline-never-collect-wrapper", lambda s, g: s.replace("use std::sync::Arc;", "use std::sync::Arc;" + chr(10) + WRAP).replace("let dbs = " + COLLECT, "let dbs = collect_map(" + COLLECT[:-len(".collect()")] + ")")),
    ("pub-inline-never-collect-wrapper", lambda s, g: s.replace("use std::sync::Arc;", "use std::sync::Arc;" + chr(10) + WRAP.replace("fn collect_map", "pub fn collect_map")).replace("let dbs = " + COLLECT, "let dbs = collect_map(" + COLLECT[:-len(".collect()")] + ")")),
    ("static-config-same-crate", same_crate),
    ("format-macro", lambda s, g: s.replace("config.to_string()", "format!(" + chr(34) + chr(123) + chr(125) + chr(34) + ", config)")),
]


def ins(b: bytes) -> list:
    return [("%s %s" % (x.mnemonic, x.op_str)) if "rip" not in x.op_str and x.mnemonic[0] not in "jc" else x.mnemonic for x in v.MD.disasm(b, 0)]


def main() -> None:
    data = (v.ROOT / v.TARGET_REL).read_bytes()
    node = v.Elf(data).read(v.FN_VA, v.FN_END - v.FN_VA)
    nb = ins(node)
    with tempfile.TemporaryDirectory() as td:
        work = Path(td) / "harness"
        shutil.copytree(HERE / "harness", work)
        src = (work / "hub/src/lib.rs").read_text()
        gc = (work / "gc/src/lib.rs").read_text()
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / "target"), RUSTFLAGS=v.EMIT_RELOCS)
        for name, f in VARIANTS:
            vs = f(src, gc)
            if name != "committed":
                v.require(vs != src, "variant %s did not change the source" % name)
            (work / "hub/src/lib.rs").write_text(vs)
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=work, env=env, check=True)
            e = v.Elf((Path(td) / "target/release/app").read_bytes())
            va, n, _sym = e.symbol(v.SYM)
            ob = ins(e.read(va, n))
            m = sum(q.size for q in difflib.SequenceMatcher(None, ob, nb, autojunk=False).get_matching_blocks())
            print("%-34s size %d/%d instructions-matched %d/%d" % (name, n, len(node), m, len(nb)))


if __name__ == "__main__":
    main()
