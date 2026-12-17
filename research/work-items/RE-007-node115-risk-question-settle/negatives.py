#!/usr/bin/env python3
"""Negative controls for the settle rebuild: source variants that must NOT match.

  a) Question without the zero-sized Cell<()> marker (Freeze: MIR GVN reuses the first q.fallback load)
  b) iterator built inline in settle instead of in the non-inline ids_of helper
  c) ids_of marked #[inline] (MIR-inlined: branchy BTreeSet::iter construction)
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

CRATE = ROOT / "src" / "node115-risk-question-settle"
START = 0x3C08E50


def variant(name, edit_src, edit_toml, args):
    with tempfile.TemporaryDirectory(prefix="qs-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_settle", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_settle-*.o")):
            funcs.update(verify.functions(obj.read_bytes()))
        body, rows = verify.pick(funcs, "settle")
        target = verify.Target()
        extent = target.fde_extent(START)
        if len(body) != extent:
            print(f"{name}: built {len(body)} B, target {extent} B: extent mismatch (not qualified)")
            return False
        result = verify.bp.compare(body, target.read(START, extent), verify.strip(rows))
        print(f"{name}: built {len(body)} B, relocation_qualified={result['relocation_qualified']}")
        return result["relocation_qualified"]


def edit(*pairs):
    def apply(text):
        for old, new in zip(pairs[::2], pairs[1::2]):
            if old not in text:
                raise SystemExit(f"variant anchor missing: {old!r}")
            text = text.replace(old, new)
        return text
    return apply


def main():
    same = lambda t: t
    temps = ["-C", "save-temps"]
    results = [
        variant("a) Freeze Question (no Cell<()> marker)",
                edit("\n    pub marker: std::cell::Cell<()>,", "",
                     ", marker: Default::default() }", " }",
                     "settled: Default::default(), marker: Default::default(),", "settled: Default::default(),"), same, temps),
        variant("b) iterator inline in settle",
                edit("ids_of(q.fallback, &q.outcomes).collect()",
                     "std::iter::once(q.fallback).chain(q.outcomes.iter().copied()).collect()"), same, temps),
        variant("c) ids_of with "+chr(35)+"[inline]",
                edit("fn ids_of(", chr(35) + "[inline]\nfn ids_of("), same, temps),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
