#!/usr/bin/env python3
"""Negative controls for the Question pretty-JSON serializer rebuild: variants that must NOT match.

  a) serde field order u before D (the u64 entry is emitted second)
  b) no serde renames (keys name/description/fallback/outcomes change the length immediates)
  c) Question without its so field (compares Question 0x3c0c1e0)
  d) Question key s instead of so (the length immediate becomes 1)
  e) no second serialize_entry<f64> caller (compares OutcomeSpec 0x3c050b0)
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

CRATE = ROOT / "src" / "node115-risk-question-json"
START = 0x3C03C10


def variant(name, edit_src, edit_toml, args, func="..QuestionSpec$GT$9serialize", start=None):
    start = START if start is None else start
    with tempfile.TemporaryDirectory(prefix="qj-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_json", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_json-*.o")):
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
    d = chr(35)
    results = [
        variant("a) u before D",
                edit("    " + d + "[serde(rename = \"D\")]\n    pub description: String,\n    " + d + "[serde(rename = \"u\")]\n    pub fallback: u64,\n",
                     "    " + d + "[serde(rename = \"u\")]\n    pub fallback: u64,\n    " + d + "[serde(rename = \"D\")]\n    pub description: String,\n"), same, temps),
        variant("b) no serde renames",
                edit("    " + d + "[serde(rename = \"N\")]\n", "", "    " + d + "[serde(rename = \"D\")]\n", "",
                     "    " + d + "[serde(rename = \"u\")]\n", "", "    " + d + "[serde(rename = \"o\")]\n", ""), same, temps),
        variant("c) Question without so",
                edit("    " + d + "[serde(rename = \"so\")]\n    pub settled: BTreeSet<(u64, u64)>,\n", ""), same, temps,
                func="..Question$GT$9serialize", start=0x3C0C1E0),
        variant("d) Question key s",
                edit("rename = \"so\"", "rename = \"s\""), same, temps,
                func="..Question$GT$9serialize", start=0x3C0C1E0),
        variant("e) no second f64 entry caller",
                edit("    black_box(<F64Caller as Serialize>::serialize::<&'static mut Pretty<'static>> as fn(&F64Caller, "
                     "&'static mut Pretty<'static>) -> Result<(), serde_json::Error>);\n", ""), same, temps,
                func="..OutcomeSpec$GT$9serialize", start=0x3C050B0),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
