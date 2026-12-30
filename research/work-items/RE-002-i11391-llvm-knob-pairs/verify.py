#!/usr/bin/env python3
"""Replay RE-002-i11391-llvm-knob-pairs from the committed files and the pinned #115 binary.

    python3 verify.py [--rebuild-root DIR]

1. Pinned binary digest.
2. knob_census.py is re-run over the work items and the registry. Both grow on main, so the census is
   bound to its base commit; the fresh census must keep >= 300 packets naming -inline-threshold and
   < 5% of #115 windows (count and bytes) backed by packets naming a tested knob.
3. The claims of the README, asserted on knob-pairs.json: the no-op controls (iil100, icold45,
   inline-call-penalty=25) give byte-identical linked code and the same 229 records as base; every
   other variant changes the code and matches fewer whole-image FDEs, and all but
   rotation-max-header-size=4 (0 records lost, >= 600 FDEs lost, none gained) reproduce fewer
   records; no variant gains more than 9 records;
   import-instr-limit=70 gives identical code whether passed to every crate or to the final
   crate only; no corrupted record target is reproduced. wrapper-pairs.json: the knob on the instantiating
   crate deps_requests alone leaves 50 records; on serde, serde_core, serde_json or chrono alone it keeps
   all 229 (at most 4 FDEs lost), although it changed serde's, serde_json's and chrono's pre-link bitcode.
4. Every record a variant loses or gains against base is re-checked from the pinned binary:
   the registered body of RE-002-node115-deps-wave-requests (built by its build.sh, which passes
   no -C llvm-args) is relocation-qualified equal to the #115 FDE bytes; a one-byte mutation of
   each target is rejected. Gained records were registered from 5- and 2-unit default builds.
5. With --rebuild-root, knob_compare.py's result on an independent build set must equal
   knob-pairs.json. MANIFEST.sha256 is checked.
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

NOOP = ("base", "iil100", "icold45", "x-inline-call-penalty=25")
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

    # 2. census replay. The work items and the registry grow on main, so the recorded census is
    #    bound to its base commit; a fresh census must keep the recorded proportions.
    census = load("knob_census").census()
    rec_census = json.loads((HERE / "knob-census.json").read_text())
    same = {**census, "base_commit": None} == {**rec_census, "base_commit": None}
    for c in (rec_census, census):
        u_ = c["windows_backed_by_packets_naming_a_tested_knob"]
        require(c["knobs"]["inline-threshold"]["packets"] >= 300, "inline-threshold packet count")
        require(u_["windows"] < 0.05 * c["node115_windows"] and u_["bytes"] < 0.05 * c["node115_window_bytes"],
                "knob-backed windows are not a small minority")
    it = census["knobs"]["inline-threshold"]
    print(f"census {'identical' if same else 'changed since ' + rec_census['base_commit'] + ', proportions hold'}: "
          f"{it['packets']} packets name -inline-threshold; packets naming a tested knob back "
          f"{census['windows_backed_by_packets_naming_a_tested_knob']['windows']} of {census['node115_windows']} windows")

    # 3. recorded claims
    doc = json.loads((HERE / "knob-pairs.json").read_text())
    require(doc["target_sha256"] == NODE, "pairs target")
    V = doc["variants"]
    base = V["base"]
    require(base["records_reproduced"] == 229, "base records")
    for v, d in V.items():
        require(d["corrupted_first_byte_reproduced"] == 0, f"{v}: corrupted control")
        if v in NOOP:
            require(d["linked_code_equals_base"] and d["records_reproduced"] == 229
                    and d["fdes_matched"] == base["fdes_matched"], f"{v}: no-op control")
        else:
            require(not d["linked_code_equals_base"], f"{v}: code unchanged")
            require(d["fdes_matched"] < base["fdes_matched"], f"{v}: whole-image FDEs not below base")
            if v == "x-rotation-max-header-size=4":
                # keeps every record; excluded on whole-image FDEs only
                require(d["records_lost_against_base"] == 0 and d["fdes_matched_by_base_only"] >= 600
                        and d["fdes_matched_by_variant_only"] == 0, f"{v}: FDE-only exclusion")
            else:
                require(d["records_reproduced"] < 229 and d["records_lost_against_base"] >= 2, f"{v}: not below base")
        require(d["records_gained_against_base"] <= 9, f"{v}: gains")
    require(["iil70", "bin-iil70"] in doc["identical_code_groups"], "final-crate import limit")
    require(sorted(NOOP) in [sorted(g) for g in doc["identical_code_groups"]], "no-op group")
    W = json.loads((HERE / "wrapper-pairs.json").read_text())["variants"]
    require(W["base"] == base, "wrapper base differs from knob base")
    for v, d in W.items():
        require(d["corrupted_first_byte_reproduced"] == 0, f"{v}: corrupted control")
        if v == "base":
            continue
        require(d["records_gained_against_base"] == 0, f"{v}: gains")
        if v == "wdeps_requests.it225":
            require(d["target_crate_prelink_bitcode_changed"] and d["records_reproduced"] == 50, v)
        else:
            require(d["records_reproduced"] == 229 and d["fdes_matched_by_base_only"] <= 4, f"{v}: not near base")
    for v in ("wserde.it225", "wserde.it100", "wserde_json.it225", "wchrono.it225"):
        require(W[v]["target_crate_prelink_bitcode_changed"], f"{v}: knob did not reach the crate")
    for v in ("wserde.it225", "wserde.it100"):
        require(W[v]["linked_code_equals_base"], f"{v}: linked code changed")
    print("wrapper-pairs.json claims OK:", ", ".join(f"{v} {d['records_reproduced']}" for v, d in W.items()))
    print("knob-pairs.json claims OK:", ", ".join(f"{v} {d['records_reproduced']}" for v, d in V.items()))

    # 4. lost/gained records against the pinned binary
    require("llvm-args" not in (REQ / "build.sh").read_text(), "requests build.sh passes llvm-args")
    rc = json.loads((REQ / "census.json").read_text())
    blob = (REQ / "bodies.bin").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == rc["bodies_sha256"], "requests bodies.bin digest")
    rec = {r["id"]: r for r in rc["records"]}
    img = u.load_target()
    ids = set()
    for d in V.values():
        ids |= set(d["records_lost_ids"] or ()) | set(d["records_gained_ids"])
    for d in W.values():
        ids |= set(d["records_lost_ids"] or ())
    for i in sorted(ids):
        r = rec[i]
        n = r["end"] - r["start"]
        require(img.fdes[r["start"]]["end"] == r["end"], f"{i}: not a complete FDE")
        body = blob[r["source_offset"]:r["source_offset"] + n]
        require(hashlib.sha256(body).hexdigest() == r["source_body_sha256"], f"{i}: body digest")
        target = img.body(r["start"], n)
        require(compare(body, target, r["relocations"])["relocation_qualified"], f"{i}: not qualified")
        masked = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x.get("width", 4))}
        k = next(k for k in range(n) if k not in masked)
        bad = target[:k] + bytes([target[k] ^ 0x40]) + target[k + 1:]
        require(not compare(body, bad, r["relocations"])["relocation_qualified"], f"{i}: mutation accepted")
    gained = {i for d in V.values() for i in d["records_gained_ids"]}
    require({rec[i]["build"] for i in gained} <= {"u5", "u2"}, "gained records come from other builds")
    print(f"{len(ids)} lost/gained records re-qualified against #115, mutations rejected; "
          f"gained ones registered from {sorted({rec[i]['build'] for i in gained})} default builds")

    # 5. rebuild and manifest
    if "--rebuild-root" in argv:
        root = Path(argv[argv.index("--rebuild-root") + 1]).resolve()
        res = load("knob_compare").result(root)
        require(json.dumps(res, indent=1, sort_keys=True) + "\n" == (HERE / "knob-pairs.json").read_text(),
                f"rebuild {root} differs from knob-pairs.json")
        res = load("wrapper_compare").result(root)
        require(json.dumps(res, indent=1, sort_keys=True) + "\n" == (HERE / "wrapper-pairs.json").read_text(),
                f"rebuild {root} differs from wrapper-pairs.json")
        print("rebuild root equals knob-pairs.json")
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'knob-census.json', 'knob-pairs.json', 'knob_build.sh', 'knob_census.py', 'knob_compare.py', 'knob_wrapper.sh', 'offline.log', 'verify.py', 'wrapper-pairs.json', 'wrapper_build.sh', 'wrapper_compare.py']
    subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST.sha256"], cwd=HERE, check=True)
    print("MANIFEST OK\nverify OK")


if __name__ == "__main__":
    main(sys.argv[1:])
