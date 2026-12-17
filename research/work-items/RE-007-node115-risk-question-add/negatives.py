#!/usr/bin/env python3
"""Negative controls for the add_outcome rebuild: source variants that must NOT match.

  a) no second caller of Question::clone (LLVM inlines the only call)
  b) ids2 insert before the outcome-set insert
  c) the +0x50 field as BTreeMap<u64, u64> (compares the clone 0x3d37ae0)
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

CRATE = ROOT / "src" / "node115-risk-question-add"
START = 0x3C093D0


def variant(name, edit_src, edit_toml, args, func="add_outcome", start=None):
    start = START if start is None else start
    with tempfile.TemporaryDirectory(prefix="qa-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_add", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_add-*.o")):
            funcs.update(verify.functions(obj.read_bytes()))
        body, rows = verify.pick(funcs, func)
        target = verify.Target()
        extent = target.fde_extent(start)
        if len(body) != extent:
            print(f"{name}: built {len(body)} B, target {extent} B: extent mismatch (not qualified)")
            return False
        result = verify.bp.compare(body, target.read(start, extent), verify.strip(rows))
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
        variant("a) no second Question::clone caller",
                edit("pub fn copy_question(q: &Question) -> Question {\n    q.clone()\n}",
                     "pub fn copy_question(q: &Question) -> Question {\n    Question { name: q.name.clone(), description: String::new(), fallback: q.fallback, "
                     "outcomes: BTreeSet::new(), settled: Default::default(), marker: Default::default() }\n}"), same, temps),
        variant("b) ids2 insert first",
                edit("    q.outcomes.insert(outcome);\n    book.ids2.insert(outcome, question);",
                     "    book.ids2.insert(outcome, question);\n    q.outcomes.insert(outcome);"), same, temps),
        variant("c) clone with BTreeMap<u64, u64> at +0x50",
                edit("pub settled: BTreeSet<(u64, u64)>,", "pub settled: std::collections::BTreeMap<u64, u64>,"),
                same, temps, func="..Question$u20$as$u20$core..clone..Clone$GT$5clone", start=0x3D37AE0),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
