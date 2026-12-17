#!/usr/bin/env python3
"""Negative controls for the question-entry rebuild: source variants that must NOT match.

  a) no collect_str build device (serialize_key<str> is inlined into the entries)
  b) no CompactFormatter serialize_u64 build device (itoa u64 write is inlined, Qid serializer not imported)
  c) Bucket key as a plain u64 instead of the Qid newtype (the key load is scheduled before the writer load)
  d) pair written as (value, key) instead of (key, value)
  e) itoa 1.0.19 (the repository's serde_json vendor default) instead of 1.0.11
  f) Bucket without the hash word (element strides shrink by 8)
  h) key nt instead of ntt for the one-field struct 0x4491020 (the key length immediate changes)
  (a applies to all windows except 0x4491020, which still qualifies without the collect device; b, d, e, f to the six pair lists; c to the four record pair lists (with a plain
  u64 key the sotq entry 0x465e1c0 still qualifies); g to 0x465e1c0)
  g) sotq values as a plain u64 instead of the Qid newtype (sotq entry becomes 1815 B)
Each variant is built in a temporary copy of the crate. Every built serialize_entry instance whose size
equals the FDE extent of a window the variant affects is compared with that window; none may qualify.
Variants b and e do not change the two ring-buffer entries (0x4658ca0, 0x465a9e0): they still qualify
under both, so those two windows are not listed for b and e.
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


def variant(name, edit_src, edit_toml=lambda t: t, windows=None):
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
        names = sorted(k for k in funcs if "15serialize_entry17h" in k or "Ntt$GT$9serialize17h" in k)
        qualified = 0
        for start in (WINDOWS if windows is None else windows):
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
    pairs = [w for w in WINDOWS if w not in (0x4658CA0, 0x465A9E0, 0x4491020)]
    cases = [
        ("a-no-collect-device", edit("    black_box(collect as", "    let _ = (collect as"),
         [w for w in WINDOWS if w != 0x4491020]),
        ("b-no-compact-u64-device", edit("    black_box(compact_u64 as", "    let _ = (compact_u64 as"), pairs),
        ("c-plain-u64-key", edit("pub struct Bucket<T, K = Qid>", "pub struct Bucket<T, K = u64>",
                                 "pub struct PairMap<T, K = Qid>", "pub struct PairMap<T, K = u64>"),
         [0x4649B80, 0x466E1A0, 0x464FB00, 0x465CAC0]),
        ("d-value-before-key", edit("        t.serialize_element(&self.key)?;\n        t.serialize_element(&self.value)?;",
                                    "        t.serialize_element(&self.value)?;\n        t.serialize_element(&self.key)?;"), pairs),
        ("f-no-hash-word", edit("    pub hash: usize,\n", ""), pairs),
        ("h-key-nt", edit("    #[serde(rename = \"ntt\")]", "    #[serde(rename = \"nt\")]"), [0x4491020]),
        # g also drops the Qv-keyed instance (0x4648350 shape), whose body equals sotq's modulo relocations.
        ("g-plain-u64-sotq-value", edit("    pub sotq: PairMap<Qid>,", "    pub sotq: PairMap<u64>,",
                                        "    black_box(entry::<Qid, Qv> as", "    let _ = (entry::<Qid, Qv> as"), [0x465E1C0]),
    ]
    failures = 0
    for name, src, windows in cases:
        failures += variant(name, src, windows=windows)
    itoa = lambda t: t.replace('itoa = { path = "vendor/itoa-1.0.11" }', f'itoa = {{ path = "{ROOT / "src"}/node-runtime/vendor/itoa-1.0.19" }}')
    failures += variant("e-itoa-1.0.19", same, itoa, windows=pairs)
    print("negative controls:", "FAIL" if failures else "all rejected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
