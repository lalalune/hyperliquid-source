"""Rebuild source variants of harness/ in a temporary copy and compare each periodic_abci_state_paths body with node FDE 0x38d8240 (negative results).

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

HELPER = "pub fn statuses_dir() -> String " + chr(123) + " format!(" + chr(34) + chr(123) + chr(125) + "/data/" + chr(123) + chr(125) + chr(34) + ", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATE_STATUSES) " + chr(125)
INLINE = "format!(" + chr(34) + chr(123) + chr(125) + "/data/" + chr(123) + chr(125) + chr(34) + ", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATE_STATUSES)"
PARAM = HELPER.replace("statuses_dir()", "data_dir(name: &str)").replace("PERIODIC_ABCI_STATE_STATUSES)", "name)")
TRAIT = ("pub trait DataName " + chr(123) + " const NAME: &'static str; fn data_dir() -> String " + chr(123) + " format!(" + chr(34) + chr(123) + chr(125) + "/data/"
         + chr(123) + chr(125) + chr(34) + ", global_constants::STATIC_CONFIG.cham_dir, Self::NAME) " + chr(125) + " " + chr(125) + chr(10)
         + "pub struct Statuses;" + chr(10) + "impl DataName for Statuses " + chr(123) + " const NAME: &'static str = PERIODIC_ABCI_STATE_STATUSES; " + chr(125))

VARIANTS = [
    ("committed", lambda s: s),
    ("trait-associated-const-helper", lambda s: s.replace(HELPER, TRAIT).replace("statuses_dir()", "Statuses::data_dir()")),
    ("name-parameter-helper", lambda s: s.replace(HELPER, PARAM).replace("statuses_dir()", "data_dir(PERIODIC_ABCI_STATE_STATUSES)")),
    ("nested-format-no-helper", lambda s: s.replace(HELPER, "").replace("statuses_dir()", INLINE)),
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
        src = (work / "statuses/src/lib.rs").read_text(encoding="utf-8")
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / "target"), RUSTFLAGS=v.EMIT_RELOCS)
        for name, f in VARIANTS:
            vs = f(src)
            if name != "committed":
                v.require(vs != src, "variant %s did not change the source" % name)
            (work / "statuses/src/lib.rs").write_text(vs, encoding="utf-8")
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=work, env=env, check=True)
            e = v.Elf((Path(td) / "target/release/app").read_bytes())
            va, n, _sym = e.symbol(v.SYM)
            ob = ins(e.read(va, n))
            m = sum(q.size for q in difflib.SequenceMatcher(None, ob, nb, autojunk=False).get_matching_blocks())
            print("%-34s size %d/%d instructions-matched %d/%d" % (name, n, len(node), m, len(nb)))


if __name__ == "__main__":
    main()
