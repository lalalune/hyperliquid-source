"""RE-010 #3924. Rebuild both link_staking_user wrappers with LLVM tail merging."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as uw

WINDOW_PREFIX = "node115-fp-ad-link-admission-"
require = uw.require


def load(name, file):
    path = HERE.parent / ("RE-010-node115-" + name) / file
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


base = load("action11-branch-layout", "verify.py")
oracle = load("reference-admission-pair", "census.py")
unwind = load("wrapper-unwind", "replay.py")
FLAGS = base.FLAGS + ["-Cllvm-args=--tail-merge-size=2"]
SITES = {124: 9, 359: 4, 646: 9, 921: 9, 1095: 4, 1114: 4, 1184: 4, 1475: 4, 1541: 4,
         1642: 9, 1927: 4, 2112: 4, 2157: 2, 2172: 9, 2188: 4, 2196: 4, 2202: 9}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compare(start, raw, code, rels):
    require(len(raw) == len(code) == 2206, "extent")
    require(len(rels) == len(SITES) and {r["offset"]: r["kind"] for r in rels} == SITES, "sites")
    for r in rels:
        off = r["offset"]
        require(r["width"] == 4 and r["addend"] == -4, "field")
        require(oracle.rel32(raw, start, off) == r["target_va"], "destination")
    result = byte_progress.compare(code, raw, rels)
    require(result["relocation_qualified"] and result["non_relocation_bytes"] == 2138, "text")
    return result


def controls(start, raw, code, rels):
    for i in range(len(raw)+2):
        if i < len(raw):
            edited = bytearray(raw)
            edited[i] ^= 1
        else:
            edited = raw[:-1] if i == len(raw) else raw + b"\0"
        try:
            compare(start, edited, code, rels)
        except ValueError:
            continue
        raise ValueError("missed change at " + str(i))


def rebuild(deps, img, target, copy, shift):
    entry = base.W2.load_entries()[copy, 11]
    start = entry["wrapper"]
    raw = target.body(start, 2206)
    # Recheck the complete negative comparison, including the original helper bindings.
    old = base.compile_copy(deps, shift, base.FLAGS)
    previous = base.verify_wrapper(img, copy, entry, *old)
    sym, code, fields = base.compile_copy(deps, shift, FLAGS)
    capture = unwind.Capture([dict(symbol=sym, source_body_sha256=sha(code))])
    previous_tempfile = base.tempfile
    try:
        base.tempfile = capture
        again = base.compile_copy(deps, shift, FLAGS)
    finally:
        base.tempfile = previous_tempfile
    require(again == (sym, code, fields), "rebuild")
    captured, _, have = capture.results[sym, sha(code)]
    require(captured == code and sym == old[0], "rustc symbol")
    delta = [i for i, (a, b) in enumerate(zip(old[1], code, strict=True)) if a != b]
    require(delta == base.RESIDUAL, "local branches")
    rels = []
    for field, prior in zip(fields, previous["relocations"], strict=True):
        for key in ("offset", "width", "kind", "addend"):
            require(field[key] == prior[key], key)
        name = field["symbol"].split(".llvm.")[0]
        require(name == prior["symbol"].split(".llvm.")[0], "symbol")
        require(base.expected_target(copy, field) == prior["target_va"], "binding")
        rels.append(dict(prior, symbol=name))
    result = compare(start, raw, code, rels)
    controls(start, raw, code, rels)
    want = target.frame(start)
    reason = uw.cause(have, want)
    require(reason == "equal", "unwind " + reason)
    require(want["filters"] == {1: (-1,)} and not want["types"], "filter")
    for k in ("cie", "cfa", "lsda"):
        bad = dict(want)
        b = want[k]
        bad[k] = bytes([b[0] ^ 1]) + b[1:]
        require(k in uw.differences(have, bad), "frame mutation")
    row = dict(start=start, end=start+len(code), index=11, copy=copy, variant=entry["variant"],
               symbol=sym, bytes=len(code), source_body_sha256=sha(code), target_body_sha256=sha(raw),
               target_hex=raw.hex(), relocations=rels, comparison=result, compiled_frame=have,
               target_frame=want, caller=oracle.caller(img, copy, 11, start), handler=entry["handler"],
               control_sha256=sha(old[1]), changed_offsets=delta)
    row["cleanup"] = unwind.cleanup(row, want, raw)
    print(copy, hex(start), hex(row["end"]), result["raw_equal_bytes"], "raw, 2138/2138 outside fields")
    print("Caller", hex(row["caller"]["call"]), "frame", reason, "cleanup", row["cleanup"])
    print("Default tail merge size differs at", delta)
    return row, code


def build():
    img = base.X.load_image()
    target = uw.load_target()
    require(sha(target.data) == base.X.SHA256, "node")
    oracle.check_shared(img)
    evm = base.W2.load_mod("evm_link_base", base.W1.EVM_DIR / "verify.py")
    depdir, eq, indexmap = base.W1.ensure_deps(evm)
    jem, = sorted(depdir.glob("libtikv_jemallocator-*.rlib"))
    deps = depdir, eq, indexmap, jem, evm
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    print(HERE.name, base.X.SHA256)
    print(rust.strip())
    print(*FLAGS)
    doc = dict(target_sha256=base.X.SHA256, rust=rust, flags=FLAGS, records=[])
    blob = bytearray()
    for copy, shift in base.COPIES:
        row, code = rebuild(deps, img, target, copy, shift)
        row["source_offset"] = len(blob)
        doc["records"].append(row)
        blob.extend(code)
    print("Rejected 4412 byte changes, four extent changes and six unwind mutations.")
    return doc, bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    base = str(HERE.relative_to(ROOT))
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"Action {r['copy']} wrapper [{r['index']}:{r['variant']}]",
            component="action-dispatch", target="node115", start=r["start"], end=r["end"],
            boundary_basis="Complete #115 .eh_frame FDE, router arm and complete rustc function section",
            target_body_sha256=r["target_body_sha256"], source_kind="first-party rebuild",
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]), evidence=census,
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    doc, bodies = build()
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()), ("bodies.bin", bodies)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
