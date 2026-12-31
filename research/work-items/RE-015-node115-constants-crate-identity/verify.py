"""RE-015 / #3909: the node #115 global_constants CGU rebuilt from src/global-constants.

The earlier packets compile private copies under harness/global_constants. This one links the
library crate itself and runs the same comparators: per-function bytes, CGU data, function
order, intra-CGU references, unwind tables and the reference census.

  verify.py            offline: recheck records.json against the node and the crate sources
  verify.py --rebuild  build harness/ with cargo +1.95.0 and compare with records.json, apart
                       from symbol hashes and addresses, which depend on the checkout path
  --write              store the rebuilt result

The captured node binary is read, never executed. The probe is built, never run.
"""
from __future__ import annotations

import argparse, hashlib, importlib.util, json, os, shutil, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/global-constants"
SOURCES = ["Cargo.toml", "src/lib.rs", "src/aws_name.rs", "src/chain.rs",
           "src/static_config.rs"]
NODE_VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def load(name: str):
    path = ROOT / "research/work-items" / name / "verify.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


O = load("RE-015-node115-constants-cgu-order")


def source_digests() -> dict:
    return {s: hashlib.sha256((CRATE / s).read_bytes()).hexdigest() for s in SOURCES}


def build(out: Path) -> Path:
    if out.exists():
        shutil.rmtree(out)
    flags = ["--remap-path-prefix=%s=global_constants" % CRATE,
             "--remap-path-prefix=%s/vendor/serde_json-1.0.152=%s" % (CRATE, NODE_VENDOR)]
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    env.pop("RUSTFLAGS", None)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-q"],
                   cwd=HERE / "harness", env=env, check=True)
    return out / "release/app"


def siblings(app: Path) -> dict:
    """Compare the unwind and census summaries with their committed ones.

    Their per-window body hashes are not compared: those bytes hold link addresses of the
    harness build and differ between links.
    """
    out = {}
    for name in ("RE-015-node115-constants-cgu-unwind-identity",
                 "RE-015-node115-constants-cgu-reference-census"):
        mod = load(name)
        new = json.loads(json.dumps(mod.analyse(app)[0]["summary"]))
        old = json.loads((mod.HERE / "records.json").read_text())["summary"]
        out[name] = dict(summary=new, differing_keys=sorted(
            k for k in set(new) | set(old) if new.get(k) != old.get(k)))
    return out


def analyse(app: Path) -> dict:
    rec = O.analyse(app)
    rec["sources"] = source_digests()
    rec["siblings"] = siblings(app)
    return rec


def portable(rec: dict) -> dict:
    """Drop what depends on the checkout path: symbol hashes, link addresses and the file digest.

    The 36 functions with one candidate keep their order through region-relative offsets. The four
    shared bodies may pair with any identical copy, so the address-order count over all 40 goes too.
    """
    out = json.loads(json.dumps(rec))
    out.pop("app_sha256")
    out["summary"].pop("inversions_all")
    for row in out["rows"]:
        row["our_symbol"] = O.key(row["our_symbol"])
        del row["our_va"]
    base = int(out["positional"]["our_region"][0], 16)
    out["positional"]["our_region"] = [int(a, 16) - base for a in out["positional"]["our_region"]]
    for row in out["positional"]["rows"]:
        row["our_va"] = int(row["our_va"], 16) - base
    return out


def check_committed(rec=None) -> dict:
    rec = rec or json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    assert rec["sources"] == source_digests(), "src/global-constants changed: rerun --rebuild --write"
    res = O.check_committed(rec)
    ident = rec["identity"]
    assert ident["cgu_fdes_relocation_qualified"] == "40/40" and ident["code_one_to_one"], "code identity"
    assert (ident["data_bytes"], ident["data_mismatches"]) == (3984, 0), "data identity"
    assert ident["location_records_node_path_differs"] == 0, "panic locations"
    assert not any(v["differing_keys"] for v in rec["siblings"].values()), "unwind or census summary"
    unwind, census = (rec["siblings"][k]["summary"] for k in sorted(rec["siblings"], reverse=True))
    assert (unwind["fde_pairs"], unwind["lsda_equal"]) == (44, 19), "unwind"
    assert (census["fields"], census["distinct_targets_ok"]) == (475, 203) and census["static_config_ok"], "census"
    return dict(res, identity=ident)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--app", type=Path, help="analyse an already built probe")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--summary-only", action="store_true")
    a = ap.parse_args()
    if not (a.rebuild or a.app):
        print(json.dumps(check_committed(), indent=1))
        return
    rec = analyse(a.app or build(ROOT / "work/re015-crate-identity"))
    if a.write:
        (HERE / "records.json").write_text(json.dumps(rec, indent=1) + "\n")
    elif not a.summary_only:
        old = json.loads((HERE / "records.json").read_text())
        assert portable(old) == portable(rec), "records.json differs from rebuild"
    pos = {k: v for k, v in rec["positional"].items() if k != "rows"}
    print(json.dumps(dict(identity=rec["identity"], **rec["summary"], positional=pos,
                          siblings=rec["siblings"]), indent=1))


if __name__ == "__main__":
    main()
