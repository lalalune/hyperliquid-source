#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-param-drops evidence for node 115."""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import re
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

WORK_ITEM = "RE-005-i3912-eip712-param-drops"
PARAM_DROP = (0x44E1FD0, 0x44E20DC)
ARRAY_DROPS = [0x44DDD50, 0x44DDDE0, 0x44DDE70, 0x44DDF00, 0x44DDF90, 0x44DE020, 0x44DE0B0, 0x44DE140]
ARRAY = "drop_in_place$LT$$u5b$$LP$alloc..string..String$C$ethabi..param_type..param_type..ParamType$RP$$u3b$$u20$"


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def node_len(node, sec, s: int) -> int:
    """Array length N from the loop counter (mov r15d, N + 1) of a node array drop."""
    body = B.target_body(node, sec, s, s + 132)
    m = re.search(re.escape(bytes([0x41, 0xBF])) + b"(....)", body, re.S)
    return int.from_bytes(m.group(1), "little") - 1


def targets(node, sec, frames) -> list[tuple[str, int, int]]:
    out = [("ParamType", PARAM_DROP[0], PARAM_DROP[1])]
    for s in ARRAY_DROPS:
        assert frames[s]["end"] == s + 132
        out.append(("[(String, ParamType); %d]" % node_len(node, sec, s), s, s + 132))
    assert frames[PARAM_DROP[0]]["end"] == PARAM_DROP[1]
    return out


def extract(build: Path) -> dict[str, dict]:
    found = dict()
    for p in sorted(glob.glob(str(build / "*.o"))):
        for f in B.parse_obj_funcs(Path(p)):
            m = re.search(re.escape(ARRAY) + r"(\d+)\$u5d\$\$GT\$", f["symbol"])
            if m:
                found["[(String, ParamType); %s]" % m.group(1)] = f
            elif "drop_in_place$LT$ethabi..param_type..param_type..ParamType$GT$" in f["symbol"]:
                found.setdefault("ParamType", f)
    return found


def registered_elsewhere() -> dict[tuple[int, int], str]:
    reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
    return dict(((w["start"], w["end"]), w["id"]) for w in reg["windows"]
                if w.get("target") == "node115" and WORK_ITEM not in str(w.get("evidence", "")))


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    f1, f2 = extract(build / "1"), extract(build / "2")
    elsewhere = registered_elsewhere()
    rebuilt, records = bytearray(), []
    for name, s, e in targets(node, sec, frames):
        fn = f1[name]
        assert fn["body"] == f2[name]["body"] and fn["relocations"] == f2[name]["relocations"], name
        tb = B.target_body(node, sec, s, e)
        cmp = byte_progress.compare(fn["body"], tb, fn["relocations"])
        print("drop_in_place<%s> %s: rebuilt %d B vs target %d B, relocation_qualified=%s"
              % (name, hex(s), len(fn["body"]), e - s, cmp["relocation_qualified"]))
        assert cmp["relocation_qualified"], name
        records.append(dict(
            id="node115-i3912-eip712-param-drop-%x" % s, component="foundation", dependency="rust-core",
            target="node115", label="drop_in_place<%s> used by the action-wire EIP-712 type builders (%s)" % (name, hex(s)),
            start=s, end=e, length=e - s, lsda=frames[s].get("lsda"), already_registered=elsewhere.get((s, e)),
            source_offset=len(rebuilt), source_body_sha256=B.sha(fn["body"]), target_body_sha256=B.sha(tb),
            compiled_symbol=fn["symbol"], relocations=fn["relocations"], comparison=cmp))
        rebuilt += fn["body"]
    (PACKET / "rebuilt.bin").write_bytes(bytes(rebuilt))
    new = [r for r in records if not r["already_registered"]]
    summary = dict(fdes=len(records), total_bytes=sum(r["length"] for r in records),
                   relocation_qualified_fdes=sum(r["comparison"]["relocation_qualified"] for r in records),
                   new_fdes=len(new), new_bytes=sum(r["length"] for r in new))
    doc = dict(work_item=WORK_ITEM, issue=3912, component="foundation", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               build="research/work-items/RE-005-i3912-eip712-struct-hash-bytes/build.sh",
               rebuilt_sha256=B.sha(bytes(rebuilt)), rebuilt_bytes=len(rebuilt), records=records, summary=summary)
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    windows = [dict(
        id=r["id"], label=r["label"], component="foundation", dependency="rust-core", target="node115",
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=br, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
        source_kind="Rust 1.95.0 drop glue from a clean-room rebuild",
        boundary_basis="Exact node #115 .text FDE extent (LSDA not compared); array drops bound by loop length N",
        evidence=rr, relocations=dict(path=rr, pointer=["records", i, "relocations"]),
    ) for i, r in enumerate(records) if not r["already_registered"]]
    delta.parent.mkdir(parents=True, exist_ok=True)
    ev = {rr: B.sha(rec.read_bytes()), br: B.sha(bytes(rebuilt))}
    delta.write_text(json.dumps(dict(schema_version=1, work_item=WORK_ITEM, issue=3912, evidence_sha256=ev,
                                     windows=windows), indent=1) + "\n", encoding="utf-8")
    print("generated %d records; %d already registered elsewhere, %d new windows (%d B)"
          % (len(records), len(records) - len(new), len(new), summary["new_bytes"]))


def self_test() -> None:
    node, sec, frames, _ = B.load_node()
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_215_2204)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(rebuilt) == doc["rebuilt_sha256"]
    want = targets(node, sec, frames)
    assert [(r["start"], r["end"]) for r in doc["records"]] == [(s, e) for _, s, e in want]
    mut = 0
    for r in doc["records"]:
        tb = B.target_body(node, sec, r["start"], r["end"])
        sb = rebuilt[r["source_offset"] : r["source_offset"] + r["length"]]
        assert B.sha(tb) == r["target_body_sha256"] and B.sha(sb) == r["source_body_sha256"]
        cmp = byte_progress.compare(sb, tb, r["relocations"])
        assert cmp == r["comparison"] and cmp["relocation_qualified"]
        covered = {x["offset"] + k for x in r["relocations"] for k in range(4)}
        i = next(i for i in range(len(sb)) if i not in covered)
        bad = bytearray(sb)
        bad[i] ^= 1
        mut += not byte_progress.compare(bytes(bad), tb, r["relocations"])["relocation_qualified"]
    n = len(doc["records"])
    assert mut == n
    sm = doc["summary"]
    print("PASS: %d/%d drop-glue FDEs relocation-qualified (%d B); new %d FDEs, %d B; %d/%d single-byte mutations rejected"
          % (sm["relocation_qualified_fdes"], n, sm["total_bytes"], sm["new_fdes"], sm["new_bytes"], mut, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from the struct-hash-bytes build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-eip712-param-drops.json"))
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
