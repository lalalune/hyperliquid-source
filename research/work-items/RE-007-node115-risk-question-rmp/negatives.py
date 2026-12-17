#!/usr/bin/env python3
"""Negative controls for the question rmp-serde serializer rebuild: source variants that must NOT match.

  a) Question.u as a plain u64 (the value load is hoisted above the key write)
  b) Question serialized only through a fn pointer to its serialize instance, no rmp_serde::to_vec
     of a Question or of a map of Questions
  c) Question key s instead of so (the length immediate becomes 1)
  d) QuestionSpec.u as a plain u64 (compares QuestionSpec 0x3c03730)
  e) TaggedName.t as a plain u64 (compares 0x3c057a0)
Each variant is built in a temporary copy of the crate; every built instance of the named function
(one per serializer type) is compared with the target FDE, and none may qualify.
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

CRATE = ROOT / "src" / "node115-risk-question-rmp"
START = 0x3C0BFE0


def variant(name, edit_src, edit_toml, args, func="..Question$GT$9serialize", start=None):
    start = START if start is None else start
    with tempfile.TemporaryDirectory(prefix="qr-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_rmp", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_rmp-*.o")):
            funcs.update(verify.functions(obj.read_bytes()))
        target = verify.Target()
        extent = target.fde_extent(start)
        names = [k for k in funcs if k.endswith("E") and func in k and "9serialize17h" in k
                 and (k.split(func)[1].startswith("17h"))]
        if not names:
            raise SystemExit(f"{name}: no instance of {func}")
        qualified = False
        for key in sorted(names):
            body, rows = funcs[key]
            if len(body) != extent:
                print(f"{name}: built {len(body)} B, target {extent} B: extent mismatch (not qualified)")
                continue
            result = verify.bp.compare(body, target.read(start, extent), verify.strip(rows))
            print(f"{name}: built {len(body)} B, relocation_qualified={result['relocation_qualified']}")
            qualified = qualified or result["relocation_qualified"]
        return qualified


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
    q = "pub outcomes: BTreeSet<u64>,"
    results = [
        variant("a) Question.u plain u64",
                edit("pub fallback: std::cell::Cell<u64>,\n        " + chr(35) + "[serde(rename = \"o\")]\n        " + q,
                     "pub fallback: u64,\n        " + chr(35) + "[serde(rename = \"o\")]\n        " + q), same, temps,
                func="..Question$GT$9serialize"),
        variant("b) fn pointer instance only",
                edit("    let mut q = std::collections::BTreeMap::new();\n    q.insert(1u64, Question::default());\n"
                     "    let _ = black_box(rmp_serde::to_vec(black_box(&q)));\n", "",
                     "    let _ = black_box(rmp_serde::to_vec(black_box(&Question::default())));\n"
                     "    let _ = black_box(rmp_serde::to_vec_named(black_box(&Question::default())));\n",
                     "    black_box(<Question as Serialize>::serialize::<&'static mut rmp_serde::Serializer<&'static mut Vec<u8>>>\n"
                     "        as fn(&Question, &'static mut rmp_serde::Serializer<&'static mut Vec<u8>>) -> Result<(), rmp_serde::encode::Error>);\n"),
                same, temps, func="..Question$GT$9serialize"),
        variant("c) Question key s",
                edit("rename = \"so\"", "rename = \"s\""), same, temps, func="..Question$GT$9serialize"),
        variant("d) QuestionSpec.u plain u64",
                edit("pub fallback: std::cell::Cell<u64>,\n        " + chr(35) + "[serde(rename = \"o\")]\n        pub outcomes: BTreeSet<(u64, u64)>,",
                     "pub fallback: u64,\n        " + chr(35) + "[serde(rename = \"o\")]\n        pub outcomes: BTreeSet<(u64, u64)>,"), same, temps,
                func="..QuestionSpec$GT$9serialize", start=0x3C03730),
        variant("e) TaggedName.t plain u64",
                edit("pub tag: std::cell::Cell<u64>,", "pub tag: u64,"), same, temps,
                func="..TaggedName$GT$9serialize", start=0x3C057A0),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
