"""RE-012 #3927. Place compiler switch cells at the addresses used by runtime functions."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import load_target, require, SHA256

# Function start, size and expected number of tables, from the original comparisons.
LINKED = {
    "RE-012-i3927-node-runtime-dec25-wave3": [(0x2AE0920, 2619, 3)],
    "RE-012-i3927-node-runtime-dec25-wave4": [(0x2AE6D70, 4692, 1), (0x2CB2570, 4692, 1)],
    "RE-009-i3910-storage-dec25-gossip-rpc": [(0x5A60A50, 5096, 6)],
    "RE-009-i3910-storage-dec25-nv-reader": [(0x5A806F0, 3732, 5)],
    "RE-009-i3910-storage-dec25-upload-check": [(0x50DA0E0, 1500, 1)],
}
ACCEPT = "RE-012-i3927-consensus-port-accept"
CLEANUP = "RE-012-i3927-async-cleanup"
SHARD = ROOT / "research/data-windows/fp-node-runtime-switch-tables.json"


def digest(b):
    return sha256(b).hexdigest()


def records():
    sources = {}
    for packet in (*LINKED, ACCEPT, CLEANUP):
        path = HERE.parent / packet / "records.json"
        data = path.read_bytes()
        doc = json.loads(data)
        require(doc["target_sha256"] == SHA256, "input target")
        sources[packet] = {"digest": digest(data), "functions": []}
        funcs = sources[packet]["functions"]
        if packet == ACCEPT:
            require(doc["start"] == 0x2CC02D0 and doc["size"] == 3659, "accept body")
            # The seven dispatches use one compiler section with PC32 addends.
            rows = [(f["offset"], 0x60BC80 + f["addend"] + 4, f["table"])
                    for f in doc["fields"] if f["kind"] == 2 and "table" in f]
            require(len(rows) == 7, "accept tables")
            funcs.append((doc["start"], doc["size"], rows))
        elif packet == CLEANUP:
            r, = [r for r in doc["records"] if r["start"] == 0x2CA4090]
            f, = [f for f in r["fields"] if f["offset"] == 29]
            require(f["kind"] == 2 and f["addend"] == -4 and len(r["case_offsets"]) == 4,
                    "cleanup PC32")
            funcs.append((r["start"], 493, [(29, 0x60B9C0, r["case_offsets"])]))
        else:
            for start, size, count in LINKED[packet]:
                r, = [r for r in doc["records"] if r["start"] == start]
                rows = []
                for f, site in zip(r["relocations"], r["sites"], strict=True):
                    if "cases" in site:
                        require(f["offset"] == site["offset"] and f["kind"] == 2 and
                                f["width"] == 4, "linked PC32")
                        rows.append((f["offset"], int(site["destination"], 16), site["cases"]))
                require(r["length"] == size and len(rows) == count, "linked table count")
                funcs.append((start, size, rows))
    data = (HERE / "errors.json").read_bytes()
    doc = json.loads(data)
    require(doc["target"] == SHA256, "error target")
    for packet, build in doc["builds"].items():
        require(digest((HERE.parent / packet / "verify.py").read_bytes()) == build["source"],
                "error compiler source")
        funcs = []
        for r in build["rows"]:
            if r["start"] == 0x5A2D540:
                # Already registered as node115-dobj6-938ee8.
                require(r["table"] == 0x938EE8, "existing Debug table")
                continue
            funcs.append((r["start"], r["size"], [(r["field"], r["table"], r["cases"])]))
        sources[packet] = {"digest": digest(data), "functions": funcs}
    return sources


def cells(start, table, offsets, boundaries):
    require(len(offsets) >= 4 and all(start+x in boundaries for x in offsets), "case boundary")
    return b"".join(struct.pack("<i", start+x-table) for x in offsets)


def measure(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    sources = records()
    out = []
    raw_tables = {}
    for packet, source in sources.items():
        for va, size, rows in source["functions"]:
            require(image.fdes[va]["end"] == va+size, "FDE")
            body = image.body(va, size)
            insns = list(md.disasm(body, va))
            require(sum(i.size for i in insns) == size, "complete decode")
            boundaries = {i.address for i in insns}
            for off, table, offsets in rows:
                ins, = [i for i in insns if i.mnemonic == "lea" and i.disp_size == 4 and
                        i.address+i.disp_offset == va+off]
                require(ins.operands[1].mem.base == capstone.x86.X86_REG_RIP and
                        ins.address+ins.size+ins.disp == table, "table reference")
                raw = cells(va, table, offsets, boundaries)
                pos = image._offset(".rodata", table)
                last = image._offset(".rodata", table+len(raw)-1)
                require(raw == image.data[pos:last+1], "table bytes")
                raw_tables[table] = raw
                out.append(dict(packet=packet, start=va, size=size, field=off,
                                table=table, cases=offsets, digest=digest(raw)))
    data = bytearray()
    windows = []
    end = 0
    for row in sorted(out, key=lambda r: r["table"]):
        start, table = row["start"], row["table"]
        require(table >= end, "overlap")
        row["offset"] = len(data)
        data.extend(raw_tables[table])
        length = len(data)-row["offset"]
        end = table+length
        windows.append(dict(
            id=f"node115-runtime-switch-{table:x}", target="node115", component="node-runtime",
            label=f"Runtime switch at {start:#x}+{row['field']:#x}", section=".rodata",
            address=table, size=length, target_body_sha256=row["digest"],
            source=dict(path=str((HERE/"tables.bin").relative_to(ROOT)), encoding="binary",
                        offset=row["offset"], length=length, body_sha256=row["digest"]),
            source_kind="Compiled Rust switch offsets placed relative to the #115 table base",
            boundary_basis="Compiler case count, complete FDE decode, PC32 reference and local branch targets",
            evidence=str((HERE/"tables.json").relative_to(ROOT)), relocations=None))
    result = dict(target=SHA256, inputs={p: s["digest"] for p, s in sources.items()}, tables=out)
    return result, bytes(data), dict(schema_version=1, windows=[], data_windows=windows)


if __name__ == "__main__":
    doc, data, shard = measure(load_target())
    for path, payload in ((HERE/"tables.json", doc), (HERE/"tables.bin", data), (SHARD, shard)):
        raw = payload if isinstance(payload, bytes) else (json.dumps(payload, indent=2)+"\n").encode()
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, path.name)
    print("Linux x86-64 #115", SHA256, "Capstone", capstone.__version__)
    for r in doc["tables"]:
        print(hex(r["start"]), hex(r["field"]), hex(r["table"]), len(r["cases"]), r["digest"])
    print("Tables", len(doc["tables"]), "cells", len(data)//4, "bytes", len(data), digest(data))
