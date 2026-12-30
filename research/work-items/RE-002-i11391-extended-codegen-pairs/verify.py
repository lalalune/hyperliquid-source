#!/usr/bin/env python3
"""Replay RE-002-i11391-extended-codegen-pairs from committed files and pinned #115.

    python3 verify.py [--rebuild-root DIR]

Checks:
1. Pinned #115 SHA-256 digest.
2. Assertions on ext-pairs.json:
   - Restated-default controls cm-small and iic5 produce byte-identical linked code to base
     (229/250 records, 28,990 whole-image FDEs).
   - Non-default LLVM optimizer knobs (iic7, sink-false, fia, rot4) and rustc -C flags
     (novec-loops, novec-slp, cm-medium) all change code and match strictly fewer whole-image
     #115 FDEs than base; iic7, sink-false, fia, novec-slp and cm-medium also lose 37..203 of
     the 229 registered harness records; cm-medium emits >2,000 non-small-model relocation
     functions vs 14 in base.
   - mangle-v0 reproduces the same 229/250 records (and 28,993 vs 28,990 whole-image FDEs),
     confirming symbol-mangling-version is not distinguishable from stripped #115 code bytes.
   - Zero corrupted-first-byte record targets are reproduced in any variant.
3. Re-qualifies every small-set lost/gained record (<=20 lost, all gained) against #115 with a
   one-byte mutation rejection control.
4. Optional --rebuild-root re-derives ext-pairs.json from an independent build root.
5. Verifies MANIFEST.sha256.
"""
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402
import unwind_compare_115 as u  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REQ = ROOT / "research/work-items/RE-002-node115-deps-wave-requests"


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == NODE, "pinned #115 digest")

    doc = json.loads((HERE / "ext-pairs.json").read_text())
    require(doc["target_sha256"] == NODE, "target digest in ext-pairs.json")
    V = doc["variants"]
    base = V["base"]
    require(base["records_reproduced"] == 229, "base records == 229")

    for v, d in V.items():
        require(d["corrupted_first_byte_reproduced"] == 0, f"{v}: corrupted control")
        if v in ("base", "cm-small", "iic5"):
            require(
                d["linked_code_equals_base"]
                and d["body_multiset_equals_base"]
                and d["records_reproduced"] == 229
                and d["fdes_matched"] == base["fdes_matched"],
                f"{v}: no-op control mismatch",
            )
        elif v == "mangle-v0":
            require(d["records_reproduced"] == 229, "mangle-v0 keeps all 229 records")
            require(
                abs(d["fdes_matched"] - base["fdes_matched"]) <= 10,
                "mangle-v0 whole-image FDEs within tiny CGU-hash partition noise",
            )
        else:
            require(not d["linked_code_equals_base"], f"{v}: expected code change")
            require(d["fdes_matched"] < base["fdes_matched"], f"{v}: whole-image FDEs not below base")
            require(d["records_reproduced"] <= 229, f"{v}: records above base")

    for v in ("iic7", "sink-false", "fia", "novec-slp", "cm-medium"):
        require(V[v]["records_lost_against_base"] >= 35, f"{v}: expected >=35 lost records")
    for v in ("rot4", "novec-loops", "novec-slp", "cm-medium"):
        require(V[v]["fdes_matched_by_variant_only"] == 0, f"{v}: unexpected variant-only FDEs")
    require(V["cm-medium"]["functions_with_non_small_relocs"] > 2000, "cm-medium emits non-small relocs")
    require(base["functions_with_non_small_relocs"] < 50, "base non-small relocs limited to TLS")
    require(["base", "cm-small", "iic5"] in [sorted(g) for g in doc["identical_code_groups"]], "no-op group")

    # Re-qualify gained/small-lost records against #115 with 1-byte mutation control
    rc = json.loads((REQ / "census.json").read_text())
    blob = (REQ / "bodies.bin").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == rc["bodies_sha256"], "requests bodies.bin digest")
    rec = {r["id"]: r for r in rc["records"]}
    img = u.load_target()
    ids = set()
    for d in V.values():
        ids |= set(d["records_lost_ids"] or ()) | set(d["records_gained_ids"])
    for i in sorted(ids):
        r = rec[i]
        n = r["end"] - r["start"]
        require(img.fdes[r["start"]]["end"] == r["end"], f"{i}: not a complete FDE")
        body = blob[r["source_offset"] : r["source_offset"] + n]
        require(hashlib.sha256(body).hexdigest() == r["source_body_sha256"], f"{i}: body digest")
        target = img.body(r["start"], n)
        require(compare(body, target, r["relocations"])["relocation_qualified"], f"{i}: not qualified")
        masked = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x.get("width", 4))}
        k = next(k for k in range(n) if k not in masked)
        bad = target[:k] + bytes([target[k] ^ 0x40]) + target[k + 1 :]
        require(not compare(body, bad, r["relocations"])["relocation_qualified"], f"{i}: mutation accepted")
    print(f"ext-pairs.json claims OK; {len(ids)} gained/lost records re-qualified with mutation controls")

    if "--rebuild-root" in argv:
        root = Path(argv[argv.index("--rebuild-root") + 1]).resolve()
        res = load("ext_compare").result(root)
        require(
            json.dumps(res, indent=1, sort_keys=True) + "\n" == (HERE / "ext-pairs.json").read_text(),
            f"rebuild {root} differs from ext-pairs.json",
        )
        print(f"rebuild root {root.name} equals ext-pairs.json")

    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'ext-pairs.json', 'ext_build.sh', 'ext_compare.py', 'offline.log', 'verify.py']
    subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST.sha256"], cwd=HERE, check=True)
    print("MANIFEST OK\nverify OK")


if __name__ == "__main__":
    main(sys.argv[1:])
