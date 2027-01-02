#!/usr/bin/env python3
"""Assemble the upper-half masked-twin packet from a pinned twin list.

Input: twins.json (twin start/length, the sibling window id and start, the
sibling's registered source excerpt and relocation reference as pinned when
this packet was registered, dependency, component and attribution basis) and
edges.json (code/data references per twin). Every source body is copied
byte-for-byte from the sibling's digest-pinned source excerpt; every relocation
row is the sibling's own recorded source-object relocation row. Nothing is
rebuilt or invented, and the live registry is not consulted.
"""
import hashlib, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402

TEXT_DELTA = 0x1000            # .text VA 0x1419300 at file offset 0x1418300
DATA_DELTA = 0x63f2ba0 - 0x63f0ba0
BIN = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(BIN).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
md = Cs(CS_ARCH_X86, CS_MODE_64)
STATS = ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
         "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def text(start, end):
    return BIN[start - TEXT_DELTA:end - TEXT_DELTA]


def sib_source(src, length):
    b = (ROOT / src["path"]).read_bytes()
    if src.get("encoding") == "hex":
        b = bytes.fromhex(b.decode())
    o = src.get("offset", 0)
    b = b[o:o + src.get("length", length)]
    if not (sha(b) == src["body_sha256"]):
        raise AssertionError(src)
    return b


def sib_relocs(ref):
    if not ref:
        return []
    v = json.loads((ROOT / ref["path"]).read_text())
    for k in ref["pointer"]:
        v = v[k]
    return [v] if isinstance(v, dict) else v


def edge_ok(site, kind, twin):
    code = BIN[site - TEXT_DELTA:site - TEXT_DELTA + 15]
    i = next(md.disasm(code, site, 1))
    if i.mnemonic == "lea":
        return "rip" in i.op_str and i.address + i.size + struct.unpack_from("<i", code, i.size - 4)[0] == twin
    return i.op_str == hex(twin) and i.mnemonic == kind


def site_values(start, body, relocs):
    return [[r["offset"], start + r["offset"] + struct.unpack_from("<i", body, r["offset"])[0] - r["addend"]]
            for r in relocs]


def main():
    rows = json.loads((HERE / "twins.json").read_text())
    edges = json.loads((HERE / "edges.json").read_text())
    blob = bytearray(); at = dict(); recs = []
    for row in rows:
        start, length, sid = row["start"], row["length"], row["sibling"]
        sstart, comp, basis = row["sibling_start"], row["component"], row["attribution_basis"]
        S = sib_source(row["sibling_source"], length); R = sib_relocs(row["sibling_relocations"])
        if sid not in at:
            at[sid] = len(blob); blob += S
        T = text(start, start + length)
        c = compare(S, T, R)
        if not (c["relocation_qualified"]):
            raise AssertionError(hex(start))
        sv = site_values(sstart, text(sstart, sstart + length), R)
        tv = site_values(start, T, R)
        e = edges[str(start)]
        if not (e["code"] or e["data"]):
            raise AssertionError(hex(start))
        for site, fde, kind in e["code"]:
            if not (edge_ok(site, kind, start)):
                raise AssertionError((hex(site), hex(start)))
        for slot in e["data"]:
            if not (struct.unpack_from("<Q", BIN, slot - DATA_DELTA)[0] in (0, start)):
                raise AssertionError()
        rec = dict(start=start, end=start + length, sibling=sid, sibling_variant=row.get("sibling_variant", "window"), sibling_start=sstart,
                   sibling_source=row["sibling_source"], sibling_relocations=row["sibling_relocations"],
                   component=comp, dependency=row["dependency"], attribution_basis=basis,
                   source_offset=at[sid], source_length=length, source_body_sha256=sha(S),
                   target_body_sha256=sha(T), relocations=R,
                   site_values=[[o, a, b] for (o, a), (_, b) in zip(sv, tv)],
                   code_edges=e["code"], data_slots=e["data"])
        rec.update((k, c[k]) for k in STATS)
        recs.append(rec)
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    doc = dict(target_sha256=sha(BIN),
               method="sibling source-body reuse over relocation-masked identical #115 FDEs",
               site_values_columns=["source_offset", "sibling_resolved", "twin_resolved"],
               records=recs)
    (HERE / "comparison.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    print("records", len(recs), "bytes", sum(r["bytes"] for r in recs), "bodies", len(at), len(blob))


if __name__ == "__main__":
    main()
