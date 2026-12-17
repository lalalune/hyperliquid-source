#!/usr/bin/env python3
"""Negative controls for the newtype deserializer rebuild: source variants that must NOT match.

  a) Outcome renamed on the wire (serde rename "Outcomes": the length immediate becomes 8)
  b) Outcome as a one-field braced struct (deserialize_struct with a field list instead of a newtype)
  c) Question as a two-field tuple struct (deserialize_tuple_struct)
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

CRATE = ROOT / "src" / "node115-risk-newtype-de"
START = 0x3C04A00


def variant(name, edit_src, edit_toml, args, func="..Outcome$GT$11deserialize", start=None):
    start = START if start is None else start
    with tempfile.TemporaryDirectory(prefix="nd-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text().replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml))
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text()))
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_newtype_de", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_newtype_de-*.o")):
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
        variant("a) Outcome renamed to Outcomes",
                edit("pub struct Outcome(pub u64);", d + "[serde(rename = \"Outcomes\")]\npub struct Outcome(pub u64);"), same, temps),
        variant("b) Outcome as a braced struct",
                edit("pub struct Outcome(pub u64);", "pub struct Outcome {\n    pub id: u64,\n}"), same, temps),
        variant("c) Question as a two-field tuple struct",
                edit("pub struct Question(pub u64);", "pub struct Question(pub u64, pub u64);"), same, temps,
                func="..Question$GT$11deserialize", start=0x3C0BF40),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
