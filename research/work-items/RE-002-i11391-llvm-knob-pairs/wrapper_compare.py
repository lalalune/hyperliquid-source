#!/usr/bin/env python3
"""Score the one-crate RUSTC_WRAPPER variants of wrapper_build.sh against node #115.

    wrapper_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]

Same test as knob_compare.py (whose `result` is reused), with the base build of knob_build.sh in
the same BUILD_ROOT as the control. For each variant it also records whether the target crate's own
pre-link bitcode changed, i.e. whether the wrapper's knob reached that invocation and altered it.
Output: wrapper-pairs.json. Nothing is executed.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("knob_compare", HERE / "knob_compare.py")
KC = importlib.util.module_from_spec(spec)
spec.loader.exec_module(KC)
require = KC.require

VARIANTS = ("base", "wserde.it225", "wserde.it100", "wserde.iil70", "wserde_core.it225", "wserde_json.it225",
            "wdeps_requests.it225", "wchrono.it225")
OUT = HERE / "wrapper-pairs.json"


KNOB_FLAG = KC.flag


def flag(v):
    return "" if v == "base" else KNOB_FLAG(v.split(".", 1)[1])


def applied(v):
    return f"--crate-name {v.split('.', 1)[0][1:]} only (RUSTC_WRAPPER knob_wrapper.sh)"


def prelink_digest(build, crate):
    """Digest of the crate's own pre-link optimised bitcode (-C save-temps `*.rcgu.bc`), to show the
    knob reached that crate's rustc invocation even when the linked code does not change."""
    deps = Path(build) / "release/deps"
    files = sorted(p for p in sorted(deps.glob(f"{crate}-*.{crate}.*-cgu.*.rcgu.bc")))
    require(files, f"no pre-link bitcode for {crate} in {deps}")
    h = hashlib.sha256()
    for p in files:
        h.update(p.name.split(".", 1)[1].encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def result(build_root):
    res = KC.result(build_root)
    for v, d in res["variants"].items():
        if v == "base":
            continue
        crate = v.split(".", 1)[0][1:]
        d["target_crate_prelink_bitcode_changed"] = prelink_digest(build_root / v, crate) != \
            prelink_digest(build_root / "base", crate)
    return res


KC.VARIANTS = VARIANTS
KC.SWEEP.UNITS = VARIANTS
KC.flag = flag
KC.applied = applied


def main(argv):
    roots = [Path(a).resolve() for a in argv if not a.startswith("--")]
    require(roots, "usage: wrapper_compare.py BUILD_ROOT [BUILD_ROOT2] [--write]")
    res = result(roots[0])
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in roots[1:]:
        require(json.dumps(result(r), indent=1, sort_keys=True) + "\n" == text, f"second build root differs: {r}")
    print("identical code:", res["identical_code_groups"])
    for v, d in res["variants"].items():
        print(f"{v:22s} records {d['records_reproduced']:3d}/250 (-{d['records_lost_against_base']} +{d['records_gained_against_base']})  "
              f"FDEs {d['fdes_matched']:6d} ({d['fde_bytes_matched']} B)  base-only {d['fdes_matched_by_base_only']:6d}  "
              f"variant-only {d['fdes_matched_by_variant_only']:4d}  same-code {d['linked_code_equals_base']}  "
              f"prelink-changed {d.get('target_crate_prelink_bitcode_changed', '-')}")
    if "--write" in argv:
        OUT.write_text(text)
        print("wrote", OUT.name)
    elif OUT.exists():
        require(OUT.read_text() == text, "wrapper-pairs.json differs from this replay")
        print("wrapper-pairs.json OK")


if __name__ == "__main__":
    main(sys.argv[1:])
