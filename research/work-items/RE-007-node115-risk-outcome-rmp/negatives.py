#!/usr/bin/env python3
"""Negative controls for the outcome rmp-serde serializer rebuild: source variants that must NOT match.

  a) OutcomeDeployer wrapping primitive_types::H160 (as in node 115) instead of [u8; 20]: the
     newtype call is inlined in this build (compares the book OutcomeSpec with 0x4d7aa20)
  b) the bare-H160 variant's deployer as Option<OutcomeDeployer> (compares 0x2bb1880)
  c) OutcomeEntry keys in the order o, d, f (compares 0x4d797f0)
  d) no standalone OutcomeSpec instances, so OutcomeSpec is inlined into OutcomeEntry
     (compares 0x4d797f0)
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

CRATE = ROOT / "src" / "node115-risk-outcome-rmp"
START = 0x4D7AA20


def variant(name, edit_src, edit_toml, args, func="book..OutcomeSpec$GT$9serialize", start=None):
    start = START if start is None else start
    with tempfile.TemporaryDirectory(prefix="or-neg-") as temp:
        crate = Path(temp) / "crate"
        shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
        toml = (crate / "Cargo.toml").read_text(encoding="utf-8").replace('path = "../', f'path = "{ROOT / "src"}/')
        (crate / "Cargo.toml").write_text(edit_toml(toml), encoding="utf-8")
        main = crate / "src" / "main.rs"
        main.write_text(edit_src(main.read_text(encoding="utf-8")), encoding="utf-8")
        subprocess.check_call(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate / "Cargo.toml"),
                               "--target-dir", str(Path(temp) / "t"), "--offline", "--release",
                               "--bin", "risk_outcome_rmp", "-q", "--", *args])
        funcs = {}
        for obj in sorted((Path(temp) / "t" / "release" / "deps").glob("risk_outcome_rmp-*.o")):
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


def edit_all(old, new):
    def apply(text):
        if old not in text:
            raise SystemExit(f"variant anchor missing: {old!r}")
        return text.replace(old, new)
    return apply


def main():
    same = lambda t: t
    temps = ["-C", "save-temps"]
    nl = chr(10)
    q = (chr(35) + '[serde(rename = "f")]' + nl + '        pub fee: f64,' + nl + '        ' + chr(35)
         + '[serde(rename = "d")]' + nl + '        pub description: String,' + nl + '    }' + nl + '}')
    swapped = (chr(35) + '[serde(rename = "d")]' + nl + '        pub description: String,' + nl + '        ' + chr(35)
               + '[serde(rename = "f")]' + nl + '        pub fee: f64,' + nl + '    }' + nl + '}')
    spec_uses = ('        let mut s = std::collections::BTreeMap::new();' + nl
                 + '        s.insert(1u64, $m::OutcomeSpec::default());' + nl
                 + '        let _ = black_box(rmp_serde::to_vec(black_box(&s)));' + nl
                 + '        let _ = black_box(rmp_serde::to_vec(black_box(&$m::OutcomeSpec::default())));' + nl)
    results = [
        variant("a) OutcomeDeployer(H160)",
                edit("pub struct OutcomeDeployer(pub [u8; 20]);", "pub struct OutcomeDeployer(pub primitive_types::H160);"),
                same, temps, func="book..OutcomeSpec$GT$9serialize", start=0x4D7AA20),
        variant("b) bare-H160 variant deployer as OutcomeDeployer",
                edit("pub deployer: Option<primitive_types::H160>,", "pub deployer: Option<super::book::OutcomeDeployer>,"),
                same, temps, func="plain..OutcomeSpec$GT$9serialize", start=0x2BB1880),
        variant("c) OutcomeEntry keys o, d, f", edit_all(q, swapped), same, temps,
                func="book..OutcomeEntry$GT$9serialize", start=0x4D797F0),
        variant("d) OutcomeSpec only inside OutcomeEntry", edit(spec_uses, ""), same, temps,
                func="book..OutcomeEntry$GT$9serialize", start=0x4D797F0),
    ]
    if any(results):
        raise SystemExit("a negative variant unexpectedly qualifies")
    print(f"negative variants rejected: {len(results)}/{len(results)}")


if __name__ == "__main__":
    main()
