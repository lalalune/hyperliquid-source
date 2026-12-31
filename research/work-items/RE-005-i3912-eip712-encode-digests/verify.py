#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-encode-digests evidence for node 115."""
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
    "fieldhashes", ROOT / "research/work-items/RE-005-i3912-eip712-struct-hash-fields/verify.py")
F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(F)
B = F.B

import byte_progress  # noqa: E402

WORK_ITEM = "RE-005-i3912-eip712-encode-digests"
DOMAIN_TYPE = b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
CHAIN_ID = 42161


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def domain_separator() -> bytes:
    return B.keccak256(B.keccak256(DOMAIN_TYPE) + B.keccak256(b"HyperliquidSignTransaction") + B.keccak256(b"1")
                       + CHAIN_ID.to_bytes(32, "big") + bytes(32))


def expected_digest(spec: dict) -> str:
    return B.keccak256(b"\x19\x01" + domain_separator() + bytes.fromhex(F.expected_struct_hash(spec))).hex()


def check_digests(text: str) -> None:
    got = dict((a, bytes(json.loads(v)).hex()) for a, v in (line.split(" ", 1) for line in text.splitlines()))
    assert len(got) == len(B.SPECS)
    for spec in B.SPECS:
        assert got[spec["start"]] == expected_digest(spec), spec["start"]


def parse_obj(path: Path) -> list[dict]:
    """Defined encode_eip712 functions of one object, with the symbol name of every relocation."""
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
        if (info & 0xF) != 2 or size == 0 or shndx >= len(secs) or "encode_eip712" not in names[idx]:
            continue
        s = secs[shndx]
        rels = sorted((o - val, x & 0xFFFFFFFF, a, names[x >> 32]) for o, x, a in relas.get(shndx, []) if val <= o < val + size)
        out.append(dict(symbol=names[idx], body=data[s["offset"] + val : s["offset"] + val + size],
                        relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rels],
                        reloc_symbols=[n for _, _, _, n in rels]))
    return out


def node_encoders(node, sec, frames, rel) -> dict[str, list[int]]:
    """For every type builder, the single FDE that GOT-calls its struct hash."""
    smap = F.struct_hash_map(node, sec)
    t = sec[".text"]
    tx = node[t["offset"] : t["offset"] + t["size"]]
    starts = sorted(frames)
    users = dict()
    for m in re.finditer(re.escape(bytes([0xFF, 0x15])), tx):
        at = t["address"] + m.start()
        users.setdefault(at + 6 + struct.unpack_from("<i", tx, m.start() + 2)[0], set()).add(
            starts[bisect.bisect_right(starts, at) - 1])
    out = dict()
    for spec in B.SPECS:
        sh = int(smap[spec["start"]][0], 16)
        found = set()
        for slot in (o for o, a in rel.items() if a == sh):
            found.update(users.get(slot, ()))
        assert len(found) == 1, (spec["start"], found)
        c = found.pop()
        out[spec["start"]] = [c, frames[c]["end"], sh]
    return out


def extract(build: Path) -> dict[str, dict]:
    funcs = [f for p in sorted(glob.glob(str(build / "*.o"))) for f in parse_obj(Path(p))]
    found = dict()
    for spec in B.SPECS:
        tag = "A" + spec["start"][2:]
        hits = [f for f in funcs if any(tag in n and "struct_hash" in n for n in f["reloc_symbols"])]
        assert len(hits) == 1, (spec["start"], len(hits))
        found[spec["start"]] = hits[0]
    return found


def bind(node, sec, frames, rel, s: int, e: int, rels, struct_hash: int) -> list[dict]:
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
            x["got_target_va"] = hex(rel[dest])
            x["binding_kind"] = "struct_hash_call" if rel[dest] == struct_hash else "got_relative"
        elif sname == ".plt":
            x["binding_kind"] = "plt_call"
        elif dest in frames:
            x["binding_kind"] = "fde_call"
        else:
            x["binding_kind"] = "data_reference"
            x["bytes_hex"] = node[off : off + 32].hex()
        out.append(x)
    assert [x["binding_kind"] for x in out].count("struct_hash_call") == 1, hex(s)
    return out


def classify(node, sec, enc, found) -> tuple[list, list]:
    ok, bad = [], []
    for spec in B.SPECS:
        s, e, _ = enc[spec["start"]]
        fn = found[spec["start"]]
        tb = B.target_body(node, sec, s, e)
        good = len(fn["body"]) == len(tb) and byte_progress.compare(fn["body"], tb, fn["relocations"])["relocation_qualified"]
        (ok if good else bad).append((spec, s, e, len(fn["body"])))
    return ok, bad


def registered_elsewhere() -> dict[tuple[int, int], str]:
    reg = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
    return dict(((w["start"], w["end"]), w["id"]) for w in reg["windows"]
                if w.get("target") == "node115" and WORK_ITEM not in str(w.get("evidence", "")))


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    enc = node_encoders(node, sec, frames, rel)
    for rep in ("1", "2"):
        F.check_hashes((build / rep / "hashes.txt").read_text(encoding="utf-8"))
        check_digests((build / rep / "digests.txt").read_text(encoding="utf-8"))
        print("build %s: 40/40 struct hashes and 40/40 encode_eip712 digests equal the independent Python EIP-712 values" % rep)
    f1, f2 = extract(build / "1"), extract(build / "2")
    for k in f1:
        assert f1[k]["body"] == f2[k]["body"] and f1[k]["relocations"] == f2[k]["relocations"], k
    ok, bad = classify(node, sec, enc, f1)
    print("encode_eip712: %d/40 relocation-qualified against the node 115 FDE that GOT-calls the same struct hash" % len(ok))
    for spec, s, e, nb in bad:
        print("unmatched %s %s: rebuilt %d B vs target %d B" % (spec["name"], hex(s), nb, e - s))
    elsewhere = registered_elsewhere()
    rebuilt, records = bytearray(), []
    for spec, s, e, _ in ok:
        fn = f1[spec["start"]]
        tb = B.target_body(node, sec, s, e)
        res = bind(node, sec, frames, rel, s, e, fn["relocations"], enc[spec["start"]][2])
        i = [x["binding_kind"] for x in res].index("struct_hash_call")
        tag = "A" + spec["start"][2:]
        assert tag in fn["reloc_symbols"][i] and "struct_hash" in fn["reloc_symbols"][i]
        records.append(dict(
            id="node115-fp-i3912-eip712-encode-%x" % s, component="action-wire", target="node115",
            label="action-wire EIP-712 encode_eip712 HyperliquidTransaction:%s (%s, struct hash %s)" % (spec["name"], hex(s), hex(enc[spec["start"]][2])),
            start=s, end=e, length=e - s, lsda=frames[s].get("lsda"), builder=spec["start"], struct_hash=hex(enc[spec["start"]][2]),
            already_registered=elsewhere.get((s, e)), source_offset=len(rebuilt), source_body_sha256=B.sha(fn["body"]),
            target_body_sha256=B.sha(tb), compiled_symbol=fn["symbol"], relocations=fn["relocations"],
            resolved_relocations=res, comparison=byte_progress.compare(fn["body"], tb, fn["relocations"]),
        ))
        rebuilt += fn["body"]
    (PACKET / "rebuilt.bin").write_bytes(bytes(rebuilt))
    new = [r for r in records if not r["already_registered"]]
    summary = dict(
        fdes=len(records), total_bytes=sum(r["length"] for r in records),
        relocation_qualified_fdes=sum(r["comparison"]["relocation_qualified"] for r in records),
        non_relocation_bytes=sum(r["comparison"]["non_relocation_bytes"] for r in records),
        equal_non_relocation_bytes=sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
        total_relocations=sum(len(r["relocations"]) for r in records),
        already_registered_fdes=len(records) - len(new), new_fdes=len(new), new_bytes=sum(r["length"] for r in new),
    )
    doc = dict(work_item=WORK_ITEM, issue=3912, component="action-wire", target_binary=B.TARGET_REL,
               target_sha256=B.TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)",
               flags="network, fields and typed rlibs: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; driver: -Clto=thin",
               rebuilt_sha256=B.sha(bytes(rebuilt)), rebuilt_bytes=len(rebuilt), records=records, summary=summary)
    rec = PACKET / "records.json"
    rec.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / "rebuilt.bin").relative_to(ROOT))
    basis = ("Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO "
             "clean-room rebuild; GOT call bound to the paired struct hash")
    windows = [dict(
        id=r["id"], label=r["label"], component="action-wire", target="node115",
        start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=br, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
        source_kind="first-party clean-room rebuild", boundary_basis=basis, evidence=rr,
        relocations=dict(path=rr, pointer=["records", i, "relocations"]),
    ) for i, r in enumerate(records) if not r["already_registered"]]
    delta.parent.mkdir(parents=True, exist_ok=True)
    ev = {rr: B.sha(rec.read_bytes()), br: B.sha(bytes(rebuilt))}
    body = dict(schema_version=1, work_item=WORK_ITEM, issue=3912, evidence_sha256=ev, windows=windows)
    delta.write_text(json.dumps(body, indent=1) + "\n", encoding="utf-8")
    print("generated %d records; %d already registered elsewhere, %d new windows (%d B)"
          % (len(records), summary["already_registered_fdes"], len(new), summary["new_bytes"]))


def self_test() -> None:
    node, sec, frames, rel = B.load_node()
    enc = node_encoders(node, sec, frames, rel)
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_226_0334)
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == B.TARGET_SHA256 and B.sha(rebuilt) == doc["rebuilt_sha256"]
    assert sorted(r["builder"] for r in doc["records"]) == sorted(s["start"] for s in B.SPECS)
    mut = shifted = 0
    for r in doc["records"]:
        s, e, sh = enc[r["builder"]]
        assert (s, e) == (r["start"], r["end"]) and hex(sh) == r["struct_hash"]
        tb = B.target_body(node, sec, s, e)
        sb = rebuilt[r["source_offset"] : r["source_offset"] + r["length"]]
        assert B.sha(tb) == r["target_body_sha256"] and B.sha(sb) == r["source_body_sha256"]
        cmp = byte_progress.compare(sb, tb, r["relocations"])
        assert cmp == r["comparison"] and cmp["relocation_qualified"]
        assert bind(node, sec, frames, rel, s, e, r["relocations"], sh) == r["resolved_relocations"]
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
    print("PASS: %d/%d encode_eip712 FDEs relocation-qualified (%d B total, %d/%d non-reloc B, %d relocations bound)"
          % (sm["relocation_qualified_fdes"], n, sm["total_bytes"], sm["equal_non_relocation_bytes"],
             sm["non_relocation_bytes"], sm["total_relocations"]))
    print("already registered elsewhere: %d FDEs; new: %d FDEs, %d B" % (sm["already_registered_fdes"], sm["new_fdes"], sm["new_bytes"]))
    print("controls: %d/%d single-byte mutations rejected, %d/%d shifted relocation maps rejected" % (mut, n, shifted, n))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", type=Path, help="build dir holding 1/ and 2/ from build.sh")
    ap.add_argument("--delta", type=Path, default=Path("work/i3912/delta-eip712-encode-digests.json"))
    ap.add_argument("--count", type=Path, help="count relocation-qualified encode_eip712 functions in one build dir")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.count:
        node, sec, frames, rel = B.load_node()
        ok, bad = classify(node, sec, node_encoders(node, sec, frames, rel), extract(a.count))
        print("encode_eip712 %d/40 relocation-qualified; unmatched sizes %s" % (len(ok), sorted(set((e - s, nb) for _, s, e, nb in bad))))
    if a.generate:
        generate(a.generate, a.delta)
    if a.self_test:
        self_test()


if __name__ == "__main__":
    main()
