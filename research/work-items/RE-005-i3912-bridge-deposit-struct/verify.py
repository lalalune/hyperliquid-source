#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-bridge-deposit-struct evidence for node 115."""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
_spec = importlib.util.spec_from_file_location(
    "builders", ROOT / "research/work-items/RE-005-i3912-eip712-type-builders/verify.py")
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)

import byte_progress  # noqa: E402

WORK_ITEM = "RE-005-i3912-bridge-deposit-struct"
START, END = 0x46CCDA0, 0x46CCF35
ARM = 0x421CDE0
LITERALS = [b"user", b"usd", b"ethId"]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def find(build: Path) -> dict:
    hits = [f for p in sorted(glob.glob(str(build / "*.o"))) for f in B.parse_obj_funcs(Path(p))
            if "bridge..BridgeDeposit$GT$" in f["symbol"] and "9serialize" in f["symbol"]]
    # Two instances: S = TaggedSerializer (the VoteEthDepositAction arm, 517 B in node, registered elsewhere)
    # and S = &mut rmp_serde::Serializer (this one). The symbol hash does not name S. The tagged instance also
    # writes the type entry, so it is the longer one.
    assert len(hits) == 2, len(hits)
    hits = [min(hits, key=lambda f: len(f["body"]))]
    return hits[0]


def arm_calls(node, sec) -> list[str]:
    """Direct calls from the matched L1ValidatorVoteBridgeDeposit arm that land on this function."""
    frames = B.load_node()[2]
    body = B.target_body(node, sec, ARM, frames[ARM]["end"])
    out = []
    for i in range(len(body) - 4):
        if body[i] == 0xE8 and ARM + i + 5 + struct.unpack_from("<i", body, i + 1)[0] == START:
            out.append(hex(ARM + i))
    return out


def bind(node, sec, rels) -> list[dict]:
    body = B.target_body(node, sec, START, END)
    out = []
    for r in rels:
        dest = START + r["offset"] - r["addend"] + struct.unpack_from("<i", body, r["offset"])[0]
        sname, off = B.file_off(sec, dest)
        x = dict(r, target_va=hex(dest), section=sname)
        lit = [m.decode() for m in LITERALS if sname == ".rodata" and node[off : off + len(m)] == m]
        if lit:
            x["binding_kind"], x["literal_prefix"] = "rodata_literal", max(lit, key=len)
        else:
            x["binding_kind"] = "code_or_data"
            x["bytes_hex"] = node[off : off + 8].hex()
        out.append(x)
    return out


def count(build: Path) -> str:
    node, sec, _, _ = B.load_node()
    fn = find(build)
    tb = B.target_body(node, sec, START, END)
    ok = len(fn["body"]) == len(tb) and byte_progress.compare(fn["body"], tb, fn["relocations"])["relocation_qualified"]
    return "BridgeDeposit::serialize %s: rebuilt %d B vs target %d B, relocation_qualified=%s" % (hex(START), len(fn["body"]), len(tb), ok)


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, _ = B.load_node()
    assert frames[START]["end"] == END
    f1, f2 = find(build / "1"), find(build / "2")
    assert f1["body"] == f2["body"] and f1["relocations"] == f2["relocations"]
    print(count(build / "1"))
    tb = B.target_body(node, sec, START, END)
    cmp = byte_progress.compare(f1["body"], tb, f1["relocations"])
    assert cmp["relocation_qualified"]
    res = bind(node, sec, f1["relocations"])
    lits = sorted(x["literal_prefix"] for x in res if x["binding_kind"] == "rodata_literal")
    print("L1ValidatorVoteBridgeDeposit arm %s calls it at %s; bound literals %s" % (hex(ARM), arm_calls(node, sec), lits))
    (PACKET / "rebuilt.bin").write_bytes(f1["body"])
    rec_doc = dict(
        id="node115-fp-i3912-bridge-deposit-struct-%x" % START, component="action-wire", target="node115",
        label="action-wire BridgeDeposit::serialize for the L1ValidatorVoteBridgeDeposit arm (rmp, %s)" % hex(START), start=START, end=END,
        length=END - START, lsda=frames[START].get("lsda"), arm_calls=arm_calls(node, sec), source_offset=0,
        source_body_sha256=B.sha(f1["body"]), target_body_sha256=B.sha(tb), compiled_symbol=f1["symbol"],
        relocations=f1["relocations"], resolved_relocations=res, comparison=cmp)
    doc = dict(work_item=WORK_ITEM, issue=3912, component="action-wire", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               flags="-Copt-level=3 -Coverflow-checks=yes -Clto=thin, sv1 lockfile as RE-005-i3912-tagged-arm-bridge-deposit",
               rebuilt_sha256=B.sha(f1["body"]), rebuilt_bytes=len(f1["body"]), records=[rec_doc])
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    win = dict(
        id=rec_doc["id"], label=rec_doc["label"], component="action-wire", target="node115", start=START, end=END,
        target_body_sha256=rec_doc["target_body_sha256"],
        source=dict(path=br, encoding="binary", offset=0, body_sha256=rec_doc["source_body_sha256"]),
        source_kind="first-party clean-room rebuild",
        boundary_basis="Exact node #115 .text FDE extent (LSDA not compared); called by the matched L1ValidatorVoteBridgeDeposit arm",
        evidence=rr, relocations=dict(path=rr, pointer=["records", 0, "relocations"]))
    delta.parent.mkdir(parents=True, exist_ok=True)
    ev = {rr: B.sha(rec.read_bytes()), br: B.sha(f1["body"])}
    delta.write_text(json.dumps(dict(schema_version=1, work_item=WORK_ITEM, issue=3912, evidence_sha256=ev,
                                     windows=[win]), indent=1) + "\n", encoding="utf-8")
    print("generated 1 record (%d B)" % (END - START))


def self_test() -> None:
    node, sec, frames, _ = B.load_node()
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_213_2104)
    sb = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(sb) == doc["rebuilt_sha256"]
    (r,) = doc["records"]
    assert (r["start"], r["end"]) == (START, END) and frames[START]["end"] == END
    assert arm_calls(node, sec) == r["arm_calls"] and len(r["arm_calls"]) >= 1
    tb = B.target_body(node, sec, START, END)
    assert B.sha(tb) == r["target_body_sha256"]
    cmp = byte_progress.compare(sb, tb, r["relocations"])
    assert cmp == r["comparison"] and cmp["relocation_qualified"]
    assert bind(node, sec, r["relocations"]) == r["resolved_relocations"]
    lits = sorted(x["literal_prefix"] for x in r["resolved_relocations"] if x["binding_kind"] == "rodata_literal")
    assert set(lits) == set(m.decode() for m in LITERALS), lits
    covered = {x["offset"] + k for x in r["relocations"] for k in range(4)}
    flips = 0
    for i in range(len(sb)):
        if i in covered:
            continue
        bad = bytearray(sb)
        bad[i] ^= 1
        flips += not byte_progress.compare(bytes(bad), tb, r["relocations"])["relocation_qualified"]
    n = len(sb) - len(covered)
    assert flips == n
    print("PASS: BridgeDeposit::serialize %s relocation-qualified (%d B, %d/%d non-reloc B, %d relocations, literals %s); "
          "%d/%d non-relocation byte flips rejected" % (hex(START), END - START, cmp["equal_non_relocation_bytes"],
                                                        cmp["non_relocation_bytes"], len(r["relocations"]), lits, flips, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-bridge-deposit-struct.json"))
    ap.add_argument("--count", type=Path, help="report BridgeDeposit::serialize for one build dir")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.count:
        print("%s: %s" % (a.count, count(a.count)))
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
