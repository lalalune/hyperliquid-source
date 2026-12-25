#!/usr/bin/env python3
"""Static checks and optional offline Linux rebuild for the unmatched 0x2531640 writer.

Default: authenticate #115 and check the exact FDE, xrefs, relocation/data witnesses,
registry absence, and positive/corruption controls. No captured code is executed.

REBUILD_ROOT=work/2531640 python3 replay.py --rebuild
  Rebuild the existing licensed harness offline at 1, 2, 4, 5, 8, 12, 16 and 32
  codegen units and require the committed negative result. The harness is only
  compiled, never run. CARGO may name a direct cargo 1.95.0 binary; otherwise
  `cargo +1.95.0` is used. Cargo's cache must already satisfy the committed lock.
"""
import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REMATCH = ROOT / "research/work-items/RE-002-node115-harness-rematch-01/rematch"
sys.path.insert(0, str(REMATCH))
import match  # noqa: E402
import target as T  # noqa: E402
from byte_progress import compare  # noqa: E402

START, END = 0x2531640, 0x2531D8E
CALLER = 0x2D57D31
POSITIVE = 0x252D310
UNITS = (1, 2, 4, 5, 8, 12, 16, 32)
DIRECT_CALLS = {
    0x2531795: 0x23876E0,
    0x2531852: 0x231E050,
    0x2531905: 0x231E050,
    0x2531974: 0x2630FD0,
    0x25319E0: 0x231E050,
    0x2531A2D: 0x25BC6C0,
    0x2531A96: 0x231E050,
    0x2531B20: 0x231E050,
    0x2531B44: 0x231E050,
    0x2531B68: 0x231E050,
    0x2531B8C: 0x231E050,
    0x2531BB0: 0x231E050,
    0x2531BD4: 0x231E050,
    0x2531BF8: 0x231E050,
    0x2531CAC: 0x231E050,
    0x2531D03: 0x231E050,
    0x2531D21: 0x231E050,
    0x2531D42: 0x231E050,
    0x2531D66: 0x231E050,
}
RIP_REFERENCES = {
    0x253172B: (3, 7, 0x64DF508),
    0x2531D74: (3, 7, 0x6433900),
    0x2531D7B: (2, 6, 0x64DF848),
    0x2531D81: (3, 7, 0x64338D0),
    0x2531D88: (2, 6, 0x64DF520),
}


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def direct_calls(data, destination):
    """Raw E8 candidates, each subsequently checked against committed disassembly."""
    section = next(s for s in T.SEC if s["name"] == ".text")
    base = section["address"]
    out, at = [], 0
    while True:
        at = data.find(b"\xe8", at)
        if at < 0 or at + 5 > len(data):
            break
        va = base + at
        if va + 5 + struct.unpack_from("<i", data, at + 1)[0] == destination:
            out.append(va)
        at += 1
    return out


def static_checks():
    require(hashlib.sha256(T.D).hexdigest() ==
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
            "wrong target")
    require(T.FDE.get(START) == END, "candidate is not the exact complete FDE")
    body = T.at(START, END - START)
    require(hashlib.sha256(body).hexdigest() ==
            "96ca2f7086ca5d4be4b09d6fa749afac6fe3513b3129a34431f65f3adda12728",
            "target body changed")
    windows, _ = T.registry()
    registered = [w for w in windows if w["start"] == START]
    if registered:
        require(len(registered) == 1, "duplicate windows at candidate start")
        w = registered[0]
        require((w["start"], w["end"]) == (START, END), "registered window extent differs from FDE")
        require(w["target_body_sha256"] == hashlib.sha256(body).hexdigest(),
                "registered target digest differs")
        require(not w.get("evidence", "").startswith("research/work-items/RE-002-node115-pretty-pair-writers/"),
                "pretty-pair-writers unexpectedly registered the negative candidate")
    else:
        require(T.free(windows).get(START) == END, "candidate is not an unmatched complete FDE")

    text = next(s for s in T.SEC if s["name"] == ".text")
    code = T.D[text["offset"]:text["offset"] + text["size"]]
    require(direct_calls(code, START) == [CALLER], "direct xref changed")
    require(direct_calls(code, START + 1) == [], "wrong-target corruption control was not rejected")
    starts = sorted(T.FDE)
    caller_start = starts[bisect.bisect_right(starts, CALLER) - 1]
    require((caller_start, T.FDE[caller_start]) == (0x2D57C60, 0x2D57D3B), "caller FDE changed")

    for site, destination in DIRECT_CALLS.items():
        offset = site - START
        require(body[offset] == 0xE8 and site + 5 + struct.unpack_from("<i", body, offset + 1)[0]
                == destination, f"direct call differs at {site:#x}")
    for site, (field, length, destination) in RIP_REFERENCES.items():
        offset = site - START
        require(site + length + struct.unpack_from("<i", body, offset + field)[0] == destination,
                f"RIP reference differs at {site:#x}")
    require(T.location(0x64338D0) ==
            ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 1979, 9),
            "begin-array panic Location differs")
    require(T.location(0x6433900) ==
            ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 1989, 9),
            "end-array panic Location differs")
    require(T.REL.get(0x64DF520) == 0x1681DA0, "add-overflow GOT destination differs")
    require(T.REL.get(0x64DF848) == 0x1681E40, "sub-overflow GOT destination differs")
    require(not [a for a, value in T.REL.items() if value == START], "unexpected address taker")

    rows = subprocess.run(["objdump", "-R", str(ROOT / "artifacts/node/115/hl-node")],
                          check=True, capture_output=True, text=True).stdout
    require(re.search(r"^0*64df508\s+R_X86_64_GLOB_DAT\s+memcpy(?:@\S+)?\s*$", rows, re.MULTILINE),
            "memcpy GLOB_DAT relocation differs")
    return {
        "target_sha256": hashlib.sha256(T.D).hexdigest(),
        "start": hex(START), "end": hex(END), "bytes": END - START,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "registered_windows_at_start": len(registered),
        "direct_call_xrefs": [hex(CALLER)],
        "caller_fde": [hex(caller_start), hex(T.FDE[caller_start])],
        "relative_address_takers": 0,
        "direct_call_destinations": sorted({hex(x) for x in DIRECT_CALLS.values()}),
        "panic_locations": ["ser.rs:1979:9", "ser.rs:1989:9"],
        "got": {"0x64df508": "R_X86_64_GLOB_DAT memcpy",
                "0x64df520": "R_X86_64_RELATIVE 0x1681da0",
                "0x64df848": "R_X86_64_RELATIVE 0x1681e40"},
    }


def positive_controls():
    packet = ROOT / "research/work-items/RE-002-node115-pretty-pair-writers"
    census = json.loads((packet / "census.json").read_bytes())
    record = next(r for r in census["records"] if r["start"] == POSITIVE)
    source = (packet / "bodies.bin").read_bytes()[:800]
    target = T.at(POSITIVE, 800)
    metrics = compare(source, target, record["relocations"])
    require(metrics["raw_equal_bytes"] == 741 and metrics["relocation_qualified"],
            "known positive writer no longer qualifies")
    rels = [(r["offset"], r["kind"], r["addend"], r.get("relaxation"))
            for r in record["relocations"]]
    mask = {i for r in record["relocations"] for i in range(r["offset"], r["offset"] + 4)}
    literal = next(i for i in range(800) if i not in mask)
    relocation = record["relocations"][0]["offset"]
    changed = bytearray(source)
    changed[literal] ^= 1
    require(T.code_equal(POSITIVE, bytes(changed), rels) is None,
            "literal corruption was accepted")
    changed = bytearray(source)
    changed[relocation] ^= 1
    require(T.code_equal(POSITIVE, bytes(changed), rels) is not None,
            "relocation-field control was not masked")
    changed_metrics = compare(bytes(changed), target, record["relocations"])
    require(changed_metrics["non_relocation_difference_offsets"] == [],
            "relocation corruption leaked into non-relocation differences")
    return {"target": hex(POSITIVE), "bytes": 800, "raw_equal_bytes": 741,
            "relocation_fields": len(rels), "literal_corruption_rejected": True,
            "relocation_corruption_remains_masked": True}


def rebuild(build_root):
    harness = ROOT / "research/work-items/RE-002-node115-pretty-pair-writers/harness"
    cargo = shlex.split(os.environ.get("CARGO", "cargo"))
    if "CARGO" not in os.environ:
        cargo.append("+1.95.0")
    profiles = []
    for units in UNITS:
        out = build_root / str(units)
        out.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), CARGO_INCREMENTAL="0",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
                   CARGO_PROFILE_RELEASE_LTO="thin", CARGO_PROFILE_RELEASE_OPT_LEVEL="3",
                   CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true", CARGO_PROFILE_RELEASE_DEBUG="0",
                   RUSTFLAGS="-C save-temps --cap-lints allow")
        command = cargo + ["--config", "target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=[]",
                           "build", "--release", "--offline", "--locked",
                           "--target", "x86_64-unknown-linux-gnu", "-j2"]
        print("+", *command, flush=True)
        run = subprocess.run(command, cwd=harness, env=env, capture_output=True, text=True)
        print(run.stdout, end="")
        print(run.stderr, end="")
        require(run.returncode == 0, f"offline build failed at {units} codegen units")
        objects = sorted((out / "target/x86_64-unknown-linux-gnu/release/deps").glob("*.o"))
        build = match.Build(objects)
        hits, _ = build.run({START: END})
        lengths = sorted({len(body) for body, rels in build.funcs})
        row = {"units": units, "emitted": build.emitted, "distinct": len(build.funcs),
               "candidate_hits": sorted(hex(x) for x in hits),
               "nearest_extents": sorted(lengths, key=lambda n: (abs(n - (END - START)), n))[:6]}
        if units == 8:
            positive, _ = build.run({POSITIVE: T.FDE[POSITIVE]})
            require(POSITIVE in positive, "rebuilt positive control missing")
            row["positive_control"] = {"target": hex(POSITIVE), "hit": True}
        profiles.append(row)
        print("PROFILE " + json.dumps(row, sort_keys=True), flush=True)
    expected = json.loads((HERE / "rebuild-summary.json").read_bytes())["profiles"]
    simplified = [{k: v for k, v in row.items() if k != "positive_control"} for row in profiles]
    expected_simplified = [{k: v for k, v in row.items() if k != "positive_control"}
                           for row in expected]
    require(simplified == expected_simplified, "rebuild differs from committed negative summary")
    print("Verified all eight offline rebuild profiles against rebuild-summary.json", flush=True)
    return profiles


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", type=Path, help="offline object/build root")
    args = parser.parse_args()
    result = {"static": static_checks(), "positive_controls": positive_controls()}
    if args.rebuild:
        result["rebuild"] = rebuild(args.rebuild.resolve())
    print("RESULT " + json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
