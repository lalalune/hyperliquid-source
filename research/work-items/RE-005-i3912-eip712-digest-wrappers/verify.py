#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-digest-wrappers evidence for node 115."""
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
_spec = importlib.util.spec_from_file_location(
    "encodes", ROOT / "research/work-items/RE-005-i3912-eip712-encode-digests/verify.py")
E = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(E)
F, B = E.F, E.B

import byte_progress  # noqa: E402

WORK_ITEM = "RE-005-i3912-eip712-digest-wrappers"
MESSAGES = [b"Failed to serialize serde JSON object", b"Failed to decode hex value",
            b"Failed to make struct hash from values", b"Failed to convert slice into byte array",
            b"Nested Eip712 struct not implemented. Failed to parse."]


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def node_wrappers(node, sec, frames, rel) -> dict[str, list[int]]:
    """Builder -> [wrapper start, end, encode_eip712 start] for the encoders whose single direct caller is 564 B."""
    enc = E.node_encoders(node, sec, frames, rel)
    t = sec[".text"]
    tx = node[t["offset"] : t["offset"] + t["size"]]
    starts = sorted(frames)
    want = set(s for s, _, _ in enc.values())
    callers = dict()
    for m in re.finditer(re.escape(bytes([0xE8])), tx):
        i = m.start()
        if i + 5 > len(tx):
            break
        d = t["address"] + i + 5 + struct.unpack_from("<i", tx, i + 1)[0]
        if d in want:
            callers.setdefault(d, set()).add(starts[bisect.bisect_right(starts, t["address"] + i) - 1])
    out = dict()
    for b0, (s, _, _) in enc.items():
        assert len(callers[s]) == 1, b0
        c = next(iter(callers[s]))
        if frames[c]["end"] - c == 564:
            out[b0] = [c, frames[c]["end"], s]
    return out


def parse_funcs(path: Path) -> list[dict]:
    """All defined functions of one object, with the symbol name of every relocation."""
    data = path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, 58)
    secs, relas, symtab = [], dict(), None
    for i in range(e_shnum):
        _, sh_type, _, _, off, size, link, info = struct.unpack_from("<IIQQQQII", data, e_shoff + i * e_shentsize)
        secs.append(dict(offset=off, size=size, link=link))
        if sh_type == 2:
            symtab = i
        elif sh_type == 4:
            relas[info] = list(struct.iter_unpack("<QQq", data[off : off + size]))
    st = secs[symtab]
    strtab = secs[st["link"]]
    names = []
    for idx in range(st["size"] // 24):
        nm = struct.unpack_from("<I", data, st["offset"] + idx * 24)[0]
        names.append(data[strtab["offset"] + nm :].split(bytes(1), 1)[0].decode())
    out = []
    for idx in range(st["size"] // 24):
        _, info, _, shndx, val, size = struct.unpack_from("<IBBHQQ", data, st["offset"] + idx * 24)
        if (info & 0xF) != 2 or size == 0 or shndx >= len(secs):
            continue
        s = secs[shndx]
        rels = sorted((o - val, x & 0xFFFFFFFF, a, names[x >> 32]) for o, x, a in relas.get(shndx, []) if val <= o < val + size)
        out.append(dict(symbol=names[idx], body=data[s["offset"] + val : s["offset"] + val + size],
                        relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rels],
                        reloc_symbols=[n for _, _, _, n in rels]))
    return out


def extract(build: Path) -> dict[str, dict]:
    funcs = [f for p in sorted(glob.glob(str(build / "*.o"))) for f in parse_funcs(Path(p))]
    tag_of = dict()
    for f in funcs:
        if "Eip71213encode_eip712" in f["symbol"]:
            tags = set(m.group(1) for n in f["reloc_symbols"] for m in [re.search(r"typed\.\.(A[0-9a-f]+)\$.*struct_hash", n)] if m)
            assert len(tags) == 1, f["symbol"]
            tag_of[f["symbol"]] = tags.pop()
    found = dict()
    for f in funcs:
        if "e712drv6digest" in f["symbol"]:
            enc = [n for n in f["reloc_symbols"] if n in tag_of]
            assert len(enc) == 1, f["symbol"]
            b0 = "0x" + tag_of[enc[0]][1:]
            assert b0 not in found
            found[b0] = f
    return found


def bind(node, sec, frames, rel, s: int, e: int, rels, encode: int) -> list[dict]:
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
        elif dest == encode:
            x["binding_kind"] = "encode_eip712_call"
        elif sname == ".plt":
            x["binding_kind"] = "plt_call"
        elif dest in frames:
            x["binding_kind"] = "fde_call"
        elif any(node[off : off + len(m)] == m for m in MESSAGES):
            x["binding_kind"] = "eip712_error_message"
            x["text"] = next(m for m in MESSAGES if node[off : off + len(m)] == m).decode()
        else:
            x["binding_kind"] = "data_reference"
            x["bytes_hex"] = node[off : off + 16].hex()
        out.append(x)
    kinds = [x["binding_kind"] for x in out]
    assert kinds.count("encode_eip712_call") == 1 and kinds.count("eip712_error_message") == 5, (hex(s), kinds)
    return out


def classify(node, sec, wr, found) -> tuple[list, list]:
    ok, bad = [], []
    for b0, (s, e, _) in sorted(wr.items()):
        fn = found[b0]
        tb = B.target_body(node, sec, s, e)
        good = len(fn["body"]) == len(tb) and byte_progress.compare(fn["body"], tb, fn["relocations"])["relocation_qualified"]
        (ok if good else bad).append((b0, s, e, len(fn["body"])))
    return ok, bad


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    wr = node_wrappers(node, sec, frames, rel)
    assert len(wr) == 20
    for rep in ("1", "2"):
        F.check_hashes((build / rep / "hashes.txt").read_text(encoding="utf-8"))
        E.check_digests((build / rep / "digests.txt").read_text(encoding="utf-8"))
        print("build %s: 40/40 struct hashes and 40/40 encode_eip712 digests equal the independent Python EIP-712 values; "
              "the driver asserted 20/20 wrapper digests equal encode_eip712" % rep)
    f1, f2 = extract(build / "1"), extract(build / "2")
    assert sorted(f1) == sorted(wr), (sorted(f1), sorted(wr))
    for k in f1:
        assert f1[k]["body"] == f2[k]["body"] and f1[k]["relocations"] == f2[k]["relocations"], k
    enc_ok, _ = E.classify(node, sec, E.node_encoders(node, sec, frames, rel), E.extract(build / "1"))
    print("encode_eip712 in this build: %d/40 relocation-qualified" % len(enc_ok))
    ok, bad = classify(node, sec, wr, f1)
    print("digest wrappers: %d/20 relocation-qualified against the node 115 FDE that calls the same encode_eip712" % len(ok))
    for b0, s, e, nb in bad:
        print("unmatched %s %s: rebuilt %d B vs target %d B" % (b0, hex(s), nb, e - s))
    names = dict((x["start"], x["name"]) for x in B.SPECS)
    rebuilt, records = bytearray(), []
    for b0, s, e, _ in ok:
        fn = f1[b0]
        tb = B.target_body(node, sec, s, e)
        records.append(dict(
            id="node115-fp-i3912-eip712-digest-wrapper-%x" % s, component="action-wire", target="node115",
            label="action-wire EIP-712 signing-digest wrapper HyperliquidTransaction:%s (%s, encode_eip712 %s)" % (names[b0], hex(s), hex(wr[b0][2])),
            start=s, end=e, length=e - s, lsda=frames[s].get("lsda"), builder=b0, encode_eip712=hex(wr[b0][2]),
            source_offset=len(rebuilt), source_body_sha256=B.sha(fn["body"]), target_body_sha256=B.sha(tb),
            compiled_symbol=fn["symbol"], relocations=fn["relocations"],
            resolved_relocations=bind(node, sec, frames, rel, s, e, fn["relocations"], wr[b0][2]),
            comparison=byte_progress.compare(fn["body"], tb, fn["relocations"]),
        ))
        rebuilt += fn["body"]
    (PACKET / "rebuilt.bin").write_bytes(bytes(rebuilt))
    summary = dict(
        fdes=len(records), total_bytes=sum(r["length"] for r in records),
        relocation_qualified_fdes=sum(r["comparison"]["relocation_qualified"] for r in records),
        non_relocation_bytes=sum(r["comparison"]["non_relocation_bytes"] for r in records),
        equal_non_relocation_bytes=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
        total_relocations=sum(len(r["relocations"]) for r in records), encode_eip712_matching_in_this_build=len(enc_ok),
    )
    doc = dict(work_item=WORK_ITEM, issue=3912, component="action-wire", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               flags="network, fields and typed rlibs: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; driver: -Clto=thin",
               rebuilt_sha256=B.sha(bytes(rebuilt)), rebuilt_bytes=len(rebuilt), records=records, summary=summary)
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    basis = ("Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO "
             "clean-room rebuild; direct call bound to the paired encode_eip712, five Eip712Error messages bound")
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
    print("generated %d records (%d B)" % (len(records), summary["total_bytes"]))


def self_test() -> None:
    node, sec, frames, rel = B.load_node()
    wr = node_wrappers(node, sec, frames, rel)
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_212_2034)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(rebuilt) == doc["rebuilt_sha256"]
    assert sorted(r["builder"] for r in doc["records"]) == sorted(wr)
    mut = shifted = 0
    for r in doc["records"]:
        s, e, enc = wr[r["builder"]]
        assert (s, e) == (r["start"], r["end"]) and hex(enc) == r["encode_eip712"]
        tb = B.target_body(node, sec, s, e)
        sb = rebuilt[r["source_offset"] : r["source_offset"] + r["length"]]
        assert B.sha(tb) == r["target_body_sha256"] and B.sha(sb) == r["source_body_sha256"]
        cmp = byte_progress.compare(sb, tb, r["relocations"])
        assert cmp == r["comparison"] and cmp["relocation_qualified"]
        assert bind(node, sec, frames, rel, s, e, r["relocations"], enc) == r["resolved_relocations"]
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
    print("PASS: %d/%d digest-wrapper FDEs relocation-qualified (%d B total, %d/%d non-reloc B, %d relocations bound)"
          % (sm["relocation_qualified_fdes"], n, sm["total_bytes"], sm["equal_non_relocation_bytes"],
             sm["non_relocation_bytes"], sm["total_relocations"]))
    print("controls: %d/%d single-byte mutations rejected, %d/%d shifted relocation maps rejected" % (mut, n, shifted, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-eip712-digest-wrappers.json"))
    ap.add_argument("--count", type=Path, help="count relocation-qualified wrappers in one build dir")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.count:
        node, sec, frames, rel = B.load_node()
        wr = node_wrappers(node, sec, frames, rel)
        ok, bad = classify(node, sec, wr, extract(a.count))
        print("digest wrappers %d/20 relocation-qualified; unmatched sizes %s" % (len(ok), sorted(set((e - s, nb) for _, s, e, nb in bad))))
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
