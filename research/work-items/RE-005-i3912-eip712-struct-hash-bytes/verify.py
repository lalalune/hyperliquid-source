#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-struct-hash-bytes evidence for node 115."""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
_spec = importlib.util.spec_from_file_location(
    "fieldhashes", ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-fields/verify.py")
F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(F)
B = F.B

import byte_progress  # noqa: E402

WORK_ITEM = "RE-005-i3912-eip712-struct-hash-bytes"
FIELDS = ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-fields"
NEW = ["0x4428520", "0x44396b0"]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def prior_unmatched() -> list[str]:
    doc = json.loads((FIELDS / "records.json").read_text(encoding="utf-8"))
    return sorted(x[1] for x in doc["summary"]["unmatched_struct_hashes"])


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    smap = F.struct_hash_map(node, sec)
    assert smap == json.loads((F.PRIOR / "struct-hash-map.json").read_text(encoding="utf-8"))
    for rep in ("1", "2"):
        F.check_hashes((build / rep / "hashes.txt").read_text(encoding="utf-8"))
        print("build %s: %d/%d printed struct hashes equal the EIP-712 encodeData hash" % (rep, len(B.SPECS), len(B.SPECS)))
    f1, f2 = F.extract(build / "1"), F.extract(build / "2")
    for k in f1:
        assert f1[k]["body"] == f2[k]["body"] and f1[k]["relocations"] == f2[k]["relocations"], k
    res = F.classify(node, sec, smap, f1)
    print("type_hash: %d/40 relocation-qualified (already registered by RE-005-i3912-eip712-type-builders)" % len(res["type_hash"]))
    print("struct_hash: %d/40 relocation-qualified" % len(res["struct_hash"]))
    for spec, kind, s, e, nb, nt in res["unmatched"]:
        print("unmatched %s %s %s..%s: rebuilt %d B vs target %d B" % (kind, spec["name"], s, e, nb, nt))
    prior = prior_unmatched()
    assert prior == NEW, prior
    new = [x for x in res["struct_hash"] if x[2] in prior]
    print("struct_hash newly matched (unmatched in RE-005-i3912-eip712-struct-hash-fields): %d/%d" % (len(new), len(prior)))
    rebuilt, records = bytearray(), []
    for spec, kind, s, e, _, _ in new:
        fn = f1[(spec["start"], kind)]
        si, ei = int(s, 16), int(e, 16)
        assert frames[si]["end"] == ei
        tb = B.target_body(node, sec, si, ei)
        records.append(dict(
            id="node115-fp-i3912-eip712-struct-hash-%s" % s[2:], component="action-wire", target="node115",
            label="action-wire EIP-712 struct hash HyperliquidTransaction:%s (%s, type builder %s)" % (spec["name"], s, spec["start"]),
            start=si, end=ei, length=ei - si, lsda=frames[si].get("lsda"), builder=spec["start"],
            encode_type=B.encode_type(spec), source_offset=len(rebuilt), source_body_sha256=B.sha(fn["body"]),
            target_body_sha256=B.sha(tb), compiled_symbol=fn["symbol"], relocations=fn["relocations"],
            resolved_relocations=F.bind(node, sec, frames, rel, int(spec["start"], 16), si, ei, fn["relocations"]),
            comparison=byte_progress.compare(fn["body"], tb, fn["relocations"]),
        ))
        rebuilt += fn["body"]
    (PACKET / "rebuilt.bin").write_bytes(bytes(rebuilt))
    summary = dict(
        fdes=len(records), total_bytes=sum(r["length"] for r in records),
        non_relocation_bytes=sum(r["comparison"]["non_relocation_bytes"] for r in records),
        equal_non_relocation_bytes=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
        relocation_qualified_fdes=sum(r["comparison"]["relocation_qualified"] for r in records),
        total_relocations=sum(len(r["relocations"]) for r in records),
        unmatched_struct_hashes=[[x[0]["name"], x[2], x[4], x[5]] for x in res["unmatched"]],
        struct_hashes_matching_in_this_build=len(res["struct_hash"]),
    )
    doc = dict(work_item=WORK_ITEM, issue=3912, component="action-wire", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               flags="network, fields and typed rlibs: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; driver: -Clto=thin",
               rebuilt_sha256=B.sha(bytes(rebuilt)), rebuilt_bytes=len(rebuilt), records=records, summary=summary)
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    basis = ("Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO "
             "clean-room rebuild; type-hash GOT call bound to the paired builder, chain tables bound")
    windows = [dict(
        id=r["id"], label=r["label"], component="action-wire", target="node115",
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=br, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
        source_kind="first-party clean-room rebuild", boundary_basis=basis, evidence=rr,
        relocations=dict(path=rr, pointer=["records", i, "relocations"]),
    ) for i, r in enumerate(records)]
    delta.parent.mkdir(parents=True, exist_ok=True)
    ev = {rr: B.sha(rec.read_bytes()), br: B.sha(bytes(rebuilt))}
    body = dict(schema_version=1, work_item=WORK_ITEM, issue=3912, evidence_sha256=ev, windows=windows)
    delta.write_text(json.dumps(body, indent=1) + "\n", encoding="utf-8")
    print("generated %d records" % len(records))


def self_test() -> None:
    node, sec, frames, rel = B.load_node()
    smap = F.struct_hash_map(node, sec)
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_217_2304)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(rebuilt) == doc["rebuilt_sha256"]
    assert sorted(hex(r["start"]) for r in doc["records"]) == NEW == prior_unmatched()
    by_builder = {s["start"]: s for s in B.SPECS}
    mut = shifted = 0
    for r in doc["records"]:
        spec = by_builder[r["builder"]]
        s, e = r["start"], r["end"]
        assert smap[r["builder"]] == [hex(s), hex(e)] and frames[s]["end"] == e
        tb = B.target_body(node, sec, s, e)
        sb = rebuilt[r["source_offset"] : r["source_offset"] + r["length"]]
        assert B.sha(tb) == r["target_body_sha256"] and B.sha(sb) == r["source_body_sha256"]
        cmp = byte_progress.compare(sb, tb, r["relocations"])
        assert cmp == r["comparison"] and cmp["relocation_qualified"]
        assert F.bind(node, sec, frames, rel, int(spec["start"], 16), s, e, r["relocations"]) == r["resolved_relocations"]
        assert r["encode_type"] == B.encode_type(spec)
        covered = {x["offset"] + k for x in r["relocations"] for k in range(4)}
        i = next(i for i in range(len(sb)) if i not in covered)
        bad = bytearray(sb)
        bad[i] ^= 1
        mut += not byte_progress.compare(bytes(bad), tb, r["relocations"])["relocation_qualified"]
        try:
            moved = [dict(x, offset=x["offset"] + 1) for x in r["relocations"]]
            shifted += not byte_progress.compare(sb, tb, moved)["relocation_qualified"]
        except ValueError:
            shifted += 1
    n = len(doc["records"])
    assert mut == n and shifted == n, (mut, shifted)
    sm = doc["summary"]
    print("PASS: %d/%d struct-hash FDEs relocation-qualified (%d B total, %d/%d non-reloc B, %d relocations bound)"
          % (sm["relocation_qualified_fdes"], n, sm["total_bytes"], sm["equal_non_relocation_bytes"],
             sm["non_relocation_bytes"], sm["total_relocations"]))
    print("all struct hashes matching in this build: %d/40; unmatched: %d"
          % (sm["struct_hashes_matching_in_this_build"], len(sm["unmatched_struct_hashes"])))
    print("controls: %d/%d single-byte mutations rejected, %d/%d shifted relocation maps rejected" % (mut, n, shifted, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-eip712-struct-hash-bytes.json"))
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
