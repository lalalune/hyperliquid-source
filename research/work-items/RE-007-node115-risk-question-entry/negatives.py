#!/usr/bin/env python3
"""Negative controls for the question-entry rebuild: source variants that must NOT match.

  a) no collect_str build device (serialize_key<str> is inlined into the entry)
  b) no CompactFormatter serialize_u64 build device (itoa u64 write is inlined, Qid serializer not imported)
  c) id as a plain u64 field instead of the Qid newtype (the id load is scheduled before the writer load)
  d) id declared before spec (id moves to element+0x0)
  e) itoa 1.0.19 (the repository's serde_json vendor default) instead of 1.0.11
  f) no unread word between spec and id (element strides shrink by 8)
Each variant is built in a temporary copy of the crate. Every built serialize_entry instance whose size
equals a window's FDE extent is compared with that window; none may qualify.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

CRATE = ROOT / "src" / "node115-risk-question-entry"
WINDOWS = [int(w["start"], 16) for w in json.loads((PACKET / "packet.json").read_text())["windows"]]


def variant(name, edit_src, edit_toml=lambda t: t):
    with tempfile.TemporaryDirectory(prefix="qe-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_question_entry", "-q", "--", "-C", "save-temps"],
                              stderr=subprocess.DEVNULL)
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_question_entry-*.risk_question_entry.*-cgu.*.rcgu.o")):
            funcs.update(verify.functions(obj.read_bytes()))
        target = verify.Target()
        names = sorted(k for k in funcs if "15serialize_entry17h" in k)
        qualified = 0
        for start in WINDOWS:
            extent = target.fde_extent(start)
            same = [k for k in names if len(funcs[k][0]) == extent]
            hits = 0
            for key in same:
                body, rows = funcs[key]
                rows = verify.resolve(rows, target.read(start, extent), start)
                if verify.bp.compare(body, target.read(start, extent), verify.strip(rows))["relocation_qualified"]:
                    hits += 1
            sizes = sorted({len(funcs[k][0]) for k in names if len(funcs[k][0]) > 1000})
            print(f"{name}: window {start:#x}: {len(same)} instance(s) of {extent} B, {hits} qualified; large instance sizes {sizes}")
            qualified += hits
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
    cases = [
        ("a-no-collect-device", edit("    black_box(collect as", "    let _ = (collect as")),
        ("b-no-compact-u64-device", edit("    black_box(compact_u64 as", "    let _ = (compact_u64 as")),
        ("c-plain-u64-id", edit("    pub id: Qid,", "    pub id: u64,")),
        ("d-id-declared-first", edit("    pub spec: T,\n    pub unread: u64,\n    pub id: Qid,",
                                     "    pub id: Qid,\n    pub spec: T,\n    pub unread: u64,")),
        ("f-no-unread-word", edit("    pub unread: u64,\n", "")),
    ]
    failures = 0
    for name, src in cases:
        failures += variant(name, src)
    itoa = lambda t: t.replace('itoa = { path = "vendor/itoa-1.0.11" }', f'itoa = {{ path = "{ROOT / "src"}/node-runtime/vendor/itoa-1.0.19" }}')
    failures += variant("e-itoa-1.0.19", same, itoa)
    print("negative controls:", "FAIL" if failures else "all rejected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
