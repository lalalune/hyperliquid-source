"""RE-001 #3929. Two orderbook descriptions under the exchange row writers."""
import csv
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
reader = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))["reader"]
from byte_progress import compare
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows

CASES = {
    0x2d39480: ("perp-rows", 0x23ddd90, 0x23ddf4f, "Perpetual"),
    0x2d39ad0: ("trailing-text", 0x23e02c0, 0x23e0568, "Spot"),
}
BIND = dict(above=0x616c7d, below=0x616c78, scale=0x5ed748, str=0x24a7c50, writer=0x64512e0,
            string=0x2cefcb0, message=0x616dd3, debug=0x6451a00, string_loc=0x6451310,
            nested=0x64512e0, error_text=0x6166cc, reserve=0x231e050)
WRITER = [0x2df70d0, 24, 8, 0x2cefa50, 0x2cef940, 0x2dd34d0]
DEBUG = [0, 0, 1, 0x2cef920]
HELPERS = [BIND["str"], 0x44e5c20, BIND["string"], DEBUG[3], WRITER[5],
           WRITER[0], WRITER[3], WRITER[4], WRITER[0], WRITER[3], WRITER[4]]
sha = reader.digest


def verify(t, idx, a, record, meta, blob, offset):
    fde = idx[a]
    n = t.fde[a]-a
    if not (n == record["entry"]["end"]-record["entry"]["start"]):
        raise AssertionError()
    raw = t.read(a, n)
    off = offset+record["offset"]
    code = blob[off:off+n]
    if not (len(code) == n and sha(code) == record["raw_sha256"]):
        raise AssertionError()
    fields = []
    placed = bytearray(code)
    for r in record["relocations"]:
        key = r["role"]
        dest = BIND.get(key, r["dest"])
        q = r["offset"]
        if not (r["kind"] in (2, 4, 9) and r["width"] == 4 and r["addend"] == -4):
            raise AssertionError()
        if not (code[q:q+4] == bytes(4) and t.dest(a, r) == dest):
            raise AssertionError()
        struct.pack_into("<i", placed, q, dest-a-q-4)
        fields.append(dict(r, dest=dest))
        if key in meta:
            m = meta[key]
            if "length" in m:
                if not (sha(t.read(dest, m["length"])) == m["sha256"]):
                    raise AssertionError()
            elif "slots" in m:
                for pos, val in enumerate(DEBUG if key == "debug" else WRITER):
                    va = dest+8*pos
                    if 8*pos in m["slots"]:
                        if not (t.rela[va] == (8, 0, val) and val in t.fde):
                            raise AssertionError()
                    else:
                        if not (va not in t.rela and int.from_bytes(t.read(va, 8), "little") == val):
                            raise AssertionError()
            else:
                if not (t.location(dest) == m["target"]):
                    raise AssertionError()
        if r["kind"] == 9:
            if not (t.rela[dest][0] in (6, 8)):
                raise AssertionError()
    if not (placed == raw and placed != raw[:-1] and placed != raw+b"\0"):
        raise AssertionError()
    stats = compare(code, raw, fields)
    if not (stats["relocation_qualified"]):
        raise AssertionError()
    for i in range(n):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (bad != placed):
            raise AssertionError()
    for field in fields:
        bad = bytearray(raw)
        bad[field["offset"]] ^= 1
        if not (compare(code, bad, fields)["relocation_qualified"] and bad != placed):
            raise AssertionError()
    cie = bytes.fromhex(record["cie"])
    if not (t.read(fde["cie"], len(cie)) == cie):
        raise AssertionError()
    old = bytes.fromhex(record["target_fde"])
    cur = t.read(fde["fde"], len(old))
    if not (len(cur) == int.from_bytes(cur[:4], "little")+4):
        raise AssertionError()
    lsda = bytes.fromhex(record["lsda"])
    if not (old[12:17] == cur[12:17] and old[21 if lsda else 17:] == cur[21 if lsda else 17:]):
        raise AssertionError()
    if not (bool(fde["lsda"]) == bool(lsda)):
        raise AssertionError()
    if lsda:
        if not (t.read(fde["lsda"], len(lsda)) == lsda):
            raise AssertionError()
    return dict(start=a, end=a+n, fde=fde, symbol=record["symbol"], source_body_sha256=sha(code),
                target_body_sha256=sha(raw), target_fde=cur.hex(), lsda=lsda.hex(), relocations=fields,
                comparison=stats, peer=record["entry"]["start"], input_offset=off), code


def check():
    t = reader.Target()
    print("Linux x86-64 #115", reader.SHA)
    idx = {r["start"]: r for r in eh_frame_records(t.b)[1]}
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    records, code, helpers = [], b"", []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (suffix, parent, pc, label) in CASES.items():
        packet = ITEMS/("RE-006-i3915-"+suffix)
        doc = json.loads((packet/"windows.json").read_text())
        if not (doc["target"]["sha256"] == reader.SHA):
            raise AssertionError()
        c = doc.get("condition", doc)
        blob = (packet/"unplaced.bin").read_bytes()
        if not (int(scope[hex(a)][1], 16) == t.fde[a]):
            raise AssertionError()
        if not ((pc, 5, "call", hex(a)) in md.disasm_lite(t.read(parent, t.fde[parent]-parent), parent)):
            raise AssertionError()
        r, b = verify(t, idx, a, c["results"][0], c["metadata"], blob, c.get("offset", 0))
        r.update(source_offset=len(code), parent=parent, call=pc, caller_bytes=t.read(pc-16, 21).hex(),
                 packet=str(packet), target_hex=t.read(a, len(b)).hex())
        records.append(r)
        code += b
        print(hex(a), hex(r["end"]), len(r["relocations"]), "fields", r["comparison"]["raw_equal_bytes"],
              "raw", r["comparison"]["non_relocation_bytes"], "fixed", len(r["lsda"])//2, "LSDA")
        if suffix == "trailing-text":
            for h, old in zip(HELPERS, c["results"][1:], strict=True):
                detail, _ = verify(t, idx, h, old, c["metadata"], blob, 0)
                helpers.append(detail)
                print("support", hex(h), detail["end"]-h)
    if not (t.rela[0x64e5a68] == (8, 0, 0x44e5c20)):
        raise AssertionError()
    print("Rejected bit flips at every byte, redirected operands and changed lengths")
    return code, dict(target_sha256=reader.SHA, records=records, uncredited_helpers=helpers,
                      writer=WRITER, debug=DEBUG)


if __name__ == "__main__":
    if not (__debug__ and sys.argv[1:] in ([], ["--register"], ["--write"])):
        raise AssertionError()
    code, doc = check()
    path = HERE/"comparison.json"
    files = {path: (json.dumps(doc, indent=2)+"\n").encode(), HERE/"bodies.bin": code}
    for p, b in files.items():
        if sys.argv[1:]:
            p.write_bytes(b)
        if not (p.read_bytes() == b):
            raise AssertionError()
        print(sha(b), p.name)
    if sys.argv[1:] == ["--register"]:
        if not (HERE.parent == ITEMS):
            raise AssertionError()
        existing = load()["windows"]
        delta = []
        for i, r in enumerate(doc["records"]):
            a = r["start"]
            key = f"node115-residual-trailing-descriptions-{a:x}"
            for w in existing:
                if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                    if not (w["id"] == key):
                        raise AssertionError()
            delta.append(dict(id=key, target="node115", component="orderbook", start=a, end=r["end"],
                              label=f"{CASES[a][3]} trailing order description under exchange ({a:#x})",
                              source_kind="Rust 1.95.0 RE-006 ThinLTO order description",
                              evidence=str(path), boundary_basis="Full FDE, row call, STT_FUNC, CFI and LSDA",
                              source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=r["source_offset"],
                                          length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                              target_body_sha256=r["target_body_sha256"],
                              relocations=dict(path=str(path), pointer=["records", i, "relocations"])))
        upsert_windows(delta, shard="research/byte-windows/fp-orderbook.json",
                       evidence={str(p): sha(b) for p, b in files.items()})
