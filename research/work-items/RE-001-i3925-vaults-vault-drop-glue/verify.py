#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-vault-drop-glue (node 115, issue 3925).

core::ptr::drop_in_place::<Vault> at 0x44e0b60 (367 B), called only by Vault::new 0x44ae320.
The harness is the RE-007-node115-vaults-identity-batch-2 workspace plus l1/src/consume.rs, which drains
the follower B-tree map and the child B-tree set by value so that IntoIter::dying_next has a second user.
Helpers (ELF reader, masked search, comparison with negative controls) come from the sibling packet
RE-001-i3925-vaults-vault-rmp-serialize/verify.py.

Default: check committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild harness/ (cargo +1.95.0, ThinLTO) and require the same body and relocations.
--write:   rebuild and rewrite bodies.bin and records.json.
"""
import argparse
import glob
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = "research/work-items/RE-001-i3925-vaults-vault-drop-glue"
SIBLING = ROOT / "research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/verify.py"
_spec = importlib.util.spec_from_file_location("i3925_vault_rmp_serialize_verify", SIBLING)
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402

START, SIZE = 0x44E0B60, 367
# Every masked occurrence of the rebuilt body; each copy must resolve all 8 relocations to the same destinations.
COPIES = [0x30253C0, 0x34AA630, 0x3D09140, 0x3F37F80, 0x44E0B60]
DROP_SYM = "drop_in_place$LT$hl_i3925_b2_base..vault..Vault$GT$"
CONTROL = (0x44AE320, 1253, "9new_vault")  # Vault::new from batch 2, rebuilt in the same build
# Relocation symbol (substring) -> expected #115 destination.
EXPECTED_DESTS = [
    ("_rjem_sdallocx", 0x64DF4A0),
    ("_Unwind_Resume", 0x63F0A50),
    ("panic_in_cleanup", 0x64DF4C0),
]
# The B-tree callees are resolved from the target; each must be a registered window.
BTREE_DESTS = {0x3913600, 0x39094E0, 0x3935F50}


def build_functions():
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS=os.environ.get("CARGO_BUILD_JOBS", "4"))
    funcs = {}
    with tempfile.TemporaryDirectory(prefix="i3925-vdrop-") as tmp:
        env["CARGO_TARGET_DIR"] = tmp
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", str(HERE / "harness/Cargo.toml")],
                       cwd=str(ROOT), env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in sorted(glob.glob(tmp + "/x86_64-unknown-linux-gnu/release/deps/hl_i3925_b2_bin-*.rcgu.o.rcgu.o")):
            obj = Path(p).read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            try:
                rows = list(V.object_relocated_functions(obj))
            except AssertionError as e:  # TLS relocations (kind 22) occur only in std objects
                print("  skipped object", Path(p).name.split(".")[-4][-12:], e.args[0][1:])
                continue
            for sym, body, relocs in rows:
                funcs.setdefault(sym, (body, relocs))
    return funcs


def pick(funcs, part, size):
    hits = [(s, b, r) for s, (b, r) in funcs.items() if part in s and len(b) == size]
    if not (len(hits) == 1):
        raise AssertionError((part, size, [(s, len(b)) for s, (b, r) in funcs.items() if part in s]))
    return hits[0]


def resolve(data, start, body, relocs):
    """Check destinations: fixed GOT/PLT ones by symbol; B-tree callees must be registered windows,
    and a rebuilt callee body is compared masked at its destination (observation only)."""
    res, dests, rod, neg = V.check(data, start, body, relocs)
    reg = {}
    for w in vreg.load()["windows"]:
        s = w["start"] if isinstance(w["start"], int) else int(w["start"], 16)
        reg[s] = (w["id"], w.get("component"), w.get("dependency"))
    table = []
    for r, d in zip(relocs, dests):
        fixed = [want for part, want in EXPECTED_DESTS if part in r["symbol"]]
        if fixed:
            if not (d == fixed[0]):
                raise AssertionError((r["symbol"], hex(d), hex(fixed[0])))
            role = "GOT/PLT"
        else:
            if not (d in BTREE_DESTS):
                raise AssertionError((r["symbol"], hex(d)))
            role = "registered %s (%s/%s)" % reg[d]
        table.append({"offset": r["offset"], "symbol": r["symbol"], "destination": hex(d), "role": role})
    return res, dests, rod, neg, table


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = V.load_target()
    built = None
    if args.rebuild or args.write:
        funcs = build_functions()
        built = pick(funcs, DROP_SYM, SIZE)
        csym, cbody, crel = pick(funcs, CONTROL[2], CONTROL[1])
        cres = V.check(data, CONTROL[0], cbody, crel)[0]
        print("control Vault::new", hex(CONTROL[0]), CONTROL[1], "B relocation_qualified", cres["relocation_qualified"])
        if not (cres["relocation_qualified"]):
            raise AssertionError()
        sym, body, relocs = built
        print("rebuilt", sym, len(body), "B,", len(relocs), "relocations")
        for r in relocs:
            cal = [(s, b, rr) for s, (b, rr) in funcs.items()
                   if s == r["symbol"] and not any(part in s for part, _ in EXPECTED_DESTS)]
            if cal:
                s, b, rr = cal[0]
                d = START + r["offset"] + 4 + int.from_bytes(V.va_bytes(data, START + r["offset"], 4), "little", signed=True)
                tgt = V.va_bytes(data, d, len(b))
                same = V.bp.compare(b, tgt, [{k: x[k] for k in ("offset", "kind", "width", "addend")} for x in rr])
                print("  callee", hex(d), len(b), "B", s[-40:], "masked-equal", same["relocation_qualified"],
                      "(observation)")
    if args.write:
        sym, body, relocs = built
        hits = V.masked_hits(data, body, relocs)
        if not (hits == COPIES):
            raise AssertionError([hex(h) for h in hits])
        recs = []
        for start in COPIES:
            recs.append(record(data, start, sym, body, relocs))
        if not (len({tuple(r["target_relocation_destinations"]) for r in recs}) == 1):
            raise AssertionError("copies resolve differently")
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps({"packet": REL, "target_sha256": V.TARGET_SHA256,
                                                       "records": recs}, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "bodies.bin").read_bytes()
    if not ([r["start"] for r in doc["records"]] == COPIES):
        raise AssertionError()
    if not (len({tuple(r["target_relocation_destinations"]) for r in doc["records"]}) == 1):
        raise AssertionError()
    for rec in doc["records"]:
        body = blob[rec["body_offset"]:rec["body_offset"] + rec["size"]]
        if not (V.sha(body) == rec["body_sha256"] == rec["source_body_sha256"]):
            raise AssertionError()
        if built:
            if not (body == built[1] and rec["relocations"] == built[2]):
                raise AssertionError("rebuild differs from committed body")
        res, dests, rod, neg, table = resolve(data, rec["start"], body, rec["relocations"])
        if not ([hex(d) for d in dests] == rec["target_relocation_destinations"] and table == rec["destination_table"]):
            raise AssertionError()
        if not (neg == rec["negative_controls"]):
            raise AssertionError()
        hits = [hex(h) for h in V.masked_hits(data, body, rec["relocations"])]
        if not (hits == rec["masked_occurrences_in_text"]):
            raise AssertionError()
        print(rec["start_va"], rec["size"], "B", {k: res[k] for k in ("raw_equal_bytes", "relocation_bytes",
              "raw_equal", "relocation_qualified")}, "relocs", len(rec["relocations"]))
        print("   negative controls", neg)
    print("masked occurrences in .text", hits)
    for t in table:
        print("   +0x%x %s -> %s %s" % (t["offset"], t["symbol"][-48:], t["destination"], t["role"]))
    if built:
        print("rebuild reproduces committed body and relocations")
    print("VERIFIED", REL + ":", len(doc["records"]), "FDEs relocation-qualified,", sum(r["size"] for r in doc["records"]),
          "B, 0 non-relocation differences")


def record(data, start, sym, body, relocs):
    res, dests, rod, neg, table = resolve(data, start, body, relocs)
    return {"id": "node115-i3925-vaults-vault-drop-glue-%x" % start, "start": start, "end": start + SIZE,
            "start_va": hex(start), "size": SIZE, "symbol": sym, "body_offset": 0,
            "body_sha256": V.sha(body), "source_offset": 0, "source_body_sha256": V.sha(body),
            "target_body_sha256": V.sha(V.va_bytes(data, start, SIZE)), "relocations": relocs,
            "target_relocation_destinations": [hex(d) for d in dests], "destination_table": table,
            "comparison": {k: v for k, v in res.items() if k != "raw_difference_offsets"},
            "negative_controls": neg, "masked_occurrences_in_text": [hex(h) for h in V.masked_hits(data, body, relocs)]}


if __name__ == "__main__":
    main()
