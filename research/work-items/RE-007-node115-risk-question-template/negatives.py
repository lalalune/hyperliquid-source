#!/usr/bin/env python3
"""Negative controls for the template_name rebuild: two source/profile variants that must NOT match.

  a) RiskError without the 0x78-byte filler variant W (enum is 0x70 bytes)
  b) system allocator, no ThinLTO, codegen-units 1, --emit=obj
Each variant is built in a temporary copy of the crate and compared with the target FDE.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

CRATE = ROOT / "src" / "node115-risk-question-template"
START = 0x3C0C7C0


def variant(name, edit_src, edit_toml, args):
    with tempfile.TemporaryDirectory(prefix="qt-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace("../node115-risk-spot-hold-release",
                                                          str(ROOT / "src" / "node115-risk-spot-hold-release"))
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_template", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_template-*.o")):
            funcs.update(verify.functions(obj.read_bytes()))
        body, rows = verify.pick(funcs, "template_name")
        target = verify.Target()
        extent = target.fde_extent(START)
        if len(body) != extent:
            print(f"{name}: built {len(body)} B, target {extent} B: extent mismatch (not qualified)")
            return False
        result = verify.bp.compare(body, target.read(START, extent), verify.strip(rows))
        print(f"{name}: built {len(body)} B, relocation_qualified={result['relocation_qualified']}")
        return result["relocation_qualified"]


def main():
    no_filler = variant("a) no 0x78 filler variant",
                        lambda s: re.sub(r"\n    W\(.*?\) = 0x101,", "", s), lambda t: t, ["-C", "save-temps"])
    no_jemalloc = variant("b) system allocator, no LTO, cgu=1",
                          lambda s: re.sub(r""+chr(35)+r"\[global_allocator\]\nstatic GLOBAL.*;\n", "", s),
                          lambda t: t.replace("codegen-units = 16", "codegen-units = 1").replace('lto = "thin"\n', ""),
                          ["--emit=obj"])
    if no_filler or no_jemalloc:
        raise SystemExit("a negative variant unexpectedly qualifies")
    print("negative variants rejected: 2/2")


if __name__ == "__main__":
    main()
