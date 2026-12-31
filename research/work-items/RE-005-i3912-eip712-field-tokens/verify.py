#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-field-tokens evidence for node 115."""
from __future__ import annotations

import argparse
import bisect
import glob
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load("builders", "research/work-items/RE-005-i3912-eip712-type-builders/verify.py")
F = _load("fieldhashes", "research/work-items/RE-005-i3912-eip712-struct-hash-fields/verify.py")

import byte_progress  # noqa: E402

WORK_ITEM = "RE-005-i3912-eip712-field-tokens"
TARGETS = [
    dict(name="agent_name_token", start=0x4527580, end=0x452766B,
         label="action-wire EIP-712 field token: ApproveAgent agentName Option<String> -> Token::String (0x4527580)"),
    dict(name="abstraction_token", start=0x3B83C80, end=0x3B83D68,
         label="action-wire EIP-712 field token: UserSetAbstraction abstraction enum Display -> Token::String (0x3b83c80)"),
]
NAMES = [b"default", b"disabled", b"dexAbstraction", b"unifiedAccount", b"portfolioMargin"]


def callers(node, sec, frames, rel, va: int) -> list[str]:
    """FDEs whose GOT-indirect calls land on va (through an R_X86_64_RELATIVE slot)."""
    t = sec[".text"]
    tx = node[t["offset"] : t["offset"] + t["size"]]
    slots = {o for o, a in rel.items() if a == va}
    starts = sorted(frames)
    out = set()
    for m in re.finditer(re.escape(bytes([0xFF, 0x15])), tx):
        at = t["address"] + m.start()
        if at + 6 + struct.unpack_from("<i", tx, m.start() + 2)[0] in slots:
            out.add(hex(starts[bisect.bisect_right(starts, at) - 1]))
    return sorted(out)


def bind(node, sec, rel, s: int, e: int, rels) -> list[dict]:
    body = B.target_body(node, sec, s, e)
    if not F.GLOB:
        F.GLOB.update(F.glob_dat(node, sec))
    out = []
    for r in rels:
        dest = s + r["offset"] - r["addend"] + struct.unpack_from("<i", body, r["offset"])[0]
        sname, off = B.file_off(sec, dest)
        x = dict(r, target_va=hex(dest), section=sname)
        if r["kind"] in B.GOT_KINDS and dest in F.GLOB:
            x["binding_kind"], x["dynamic_symbol"] = "got_glob_dat", F.GLOB[dest]
        elif r["kind"] in B.GOT_KINDS:
            assert dest in rel, hex(dest)
            x["binding_kind"], x["got_target_va"] = "got_relative", hex(rel[dest])
        elif sname == ".plt":
            x["binding_kind"] = "plt_call"
        elif sname == ".data.rel.ro" and all(dest + 8 * i in rel for i in range(5)):
            names = []
            for i, n in enumerate(NAMES):
                _, p = B.file_off(sec, rel[dest + 8 * i])
                names.append(node[p : p + len(n)])
            assert names == NAMES, names
            x["binding_kind"] = "abstraction_name_pointer_table"
        elif sname == ".rodata" and list(struct.unpack_from("<5Q", node, off)) == [len(n) for n in NAMES]:
            x["binding_kind"] = "abstraction_name_length_table"
        else:
            x["binding_kind"] = "data_reference"
            x["bytes_hex"] = node[off : off + 16].hex()
        out.append(x)
    return out


def extract(build: Path) -> dict[str, dict]:
    funcs = [f for p in sorted(glob.glob(str(build / "*.o"))) for f in B.parse_obj_funcs(Path(p))]
    found = {}
    for t in TARGETS:
        key = "6fields%d%s" % (len(t["name"]), t["name"])
        hits = [f for f in funcs if key in f["symbol"]]
        assert len(hits) == 1, (t["name"], len(hits))
        found[t["name"]] = hits[0]
    return found


def count(node, sec, found) -> list[str]:
    lines = []
    for t in TARGETS:
        fn = found[t["name"]]
        tb = B.target_body(node, sec, t["start"], t["end"])
        ok = len(fn["body"]) == len(tb) and byte_progress.compare(fn["body"], tb, fn["relocations"])["relocation_qualified"]
        lines.append("%s %s: rebuilt %d B vs target %d B, relocation_qualified=%s"
                     % (t["name"], hex(t["start"]), len(fn["body"]), len(tb), ok))
    return lines


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    f1, f2 = extract(build / "1"), extract(build / "2")
    for k in f1:
        assert f1[k]["body"] == f2[k]["body"] and f1[k]["relocations"] == f2[k]["relocations"], k
    for line in count(node, sec, f1):
        print(line)
    rebuilt, records = bytearray(), []
    for t in TARGETS:
        fn = f1[t["name"]]
        s, e = t["start"], t["end"]
        assert frames[s]["end"] == e
        tb = B.target_body(node, sec, s, e)
        cmp = byte_progress.compare(fn["body"], tb, fn["relocations"])
        assert cmp["relocation_qualified"], t["name"]
        records.append(dict(
            id="node115-fp-i3912-eip712-field-token-%x" % s, component="action-wire", target="node115",
            label=t["label"], start=s, end=e, length=e - s, lsda=frames[s].get("lsda"),
            got_callers=callers(node, sec, frames, rel, s), source_offset=len(rebuilt),
            source_body_sha256=B.sha(fn["body"]), target_body_sha256=B.sha(tb), compiled_symbol=fn["symbol"],
            relocations=fn["relocations"], resolved_relocations=bind(node, sec, rel, s, e, fn["relocations"]),
            comparison=cmp,
        ))
        print("%s: GOT callers %s" % (t["name"], records[-1]["got_callers"]))
        rebuilt += fn["body"]
    (PACKET / "rebuilt.bin").write_bytes(bytes(rebuilt))
    summary = dict(
        fdes=len(records), total_bytes=sum(r["length"] for r in records),
        non_relocation_bytes=sum(r["comparison"]["non_relocation_bytes"] for r in records),
        equal_non_relocation_bytes=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
        relocation_qualified_fdes=sum(r["comparison"]["relocation_qualified"] for r in records),
        total_relocations=sum(len(r["relocations"]) for r in records),
    )
    doc = dict(work_item=WORK_ITEM, issue=3912, component="action-wire", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               flags="fields rlib: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; "
                     "driver: -Clto=thin, jemalloc global allocator",
               rebuilt_sha256=B.sha(bytes(rebuilt)), rebuilt_bytes=len(rebuilt), records=records, summary=summary)
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    basis = ("Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO "
             "clean-room rebuild; GOT, PLT and name-table relocations bound at the #115 site")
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
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_224_0234)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(rebuilt) == doc["rebuilt_sha256"]
    mut = shifted = 0
    for r, t in zip(doc["records"], TARGETS, strict=True):
        s, e = r["start"], r["end"]
        assert (s, e) == (t["start"], t["end"]) and frames[s]["end"] == e
        assert callers(node, sec, frames, rel, s) == r["got_callers"]
        tb = B.target_body(node, sec, s, e)
        sb = rebuilt[r["source_offset"] : r["source_offset"] + r["length"]]
        assert B.sha(tb) == r["target_body_sha256"] and B.sha(sb) == r["source_body_sha256"]
        cmp = byte_progress.compare(sb, tb, r["relocations"])
        assert cmp == r["comparison"] and cmp["relocation_qualified"]
        assert bind(node, sec, rel, s, e, r["relocations"]) == r["resolved_relocations"]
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
    print("PASS: %d/%d field-token FDEs relocation-qualified (%d B total, %d/%d non-reloc B, %d relocations bound)"
          % (sm["relocation_qualified_fdes"], n, sm["total_bytes"], sm["equal_non_relocation_bytes"],
             sm["non_relocation_bytes"], sm["total_relocations"]))
    print("controls: %d/%d single-byte mutations rejected, %d/%d shifted relocation maps rejected" % (mut, n, shifted, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-eip712-field-tokens.json"))
    ap.add_argument("--count", type=Path, help="report both helpers for one build dir")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.count:
        node, sec, _, _ = B.load_node()
        for line in count(node, sec, extract(a.count)):
            print("%s: %s" % (a.count, line))
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
